import React, { createContext, useContext, useEffect, useRef, useState } from 'react';
import {
  createUserWithEmailAndPassword,
  onAuthStateChanged,
  sendEmailVerification,
  sendPasswordResetEmail,
  signInWithEmailAndPassword,
  signInWithPopup,
  signOut as firebaseSignOut,
  updateProfile,
  type User,
} from 'firebase/auth';
import type { ProviderHealthStatus } from '../../shared/types';
import {
  auth,
  googleProvider,
  isFirestoreOfflineError,
  retryFirestoreConnection,
  subscribeFirestoreConnectionError,
  testFirestoreConnection,
  waitForFirestoreReady,
} from '../lib/firebase';
import {
  ensureUserProfileAndSubscription,
  type SubscriptionDoc,
  type UserProfileDoc,
} from '../services/firestoreService';

interface AuthContextValue {
  user: User | null;
  profile: UserProfileDoc | null;
  subscription: SubscriptionDoc | null;
  providerHealth: ProviderHealthStatus | null;
  authReady: boolean;
  isAdmin: boolean;
  authError: string | null;
  firestoreNotice: string | null;
  verificationBannerNotice: string | null;
  clearAuthError: () => void;
  signInWithGoogle: () => Promise<void>;
  signInWithEmail: (email: string, password: string) => Promise<void>;
  registerWithEmail: (name: string, email: string, password: string) => Promise<void>;
  resetPassword: (email: string) => Promise<void>;
  resendVerificationEmail: () => Promise<void>;
  signOut: () => Promise<void>;
  refreshUserData: () => Promise<void>;
  retryFirestore: () => Promise<void>;
  refreshProviderHealth: () => Promise<void>;
  getIdToken: (forceRefresh?: boolean) => Promise<string | null>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function friendlyAuthError(err: unknown): string {
  const code =
    typeof err === 'object' && err !== null && 'code' in err
      ? String((err as { code?: unknown }).code)
      : '';
  switch (code) {
    case 'auth/operation-not-allowed':
      return 'Email/Password sign-in is not yet enabled in Firebase Console. Use Google Sign-In or enable Email/Password under Firebase Authentication > Sign-in method.';
    case 'auth/invalid-credential':
    case 'auth/wrong-password':
    case 'auth/user-not-found':
      return 'Invalid email address or password.';
    case 'auth/email-already-in-use':
      return 'An account with this email already exists. Try signing in instead.';
    case 'auth/weak-password':
      return 'Password should be at least 6 characters long.';
    case 'auth/popup-closed-by-user':
      return 'Google sign-in popup was closed before completing authentication.';
    case 'auth/popup-blocked':
      return 'Your browser blocked the sign-in popup. Please allow popups for this site and try again.';
    case 'auth/too-many-requests':
      return 'Too many authentication attempts. Please wait a moment and try again.';
    case 'auth/unauthorized-domain':
      return 'This domain is not authorized in Firebase Authentication. Add it under Firebase Console > Authentication > Settings > Authorized domains.';
    default:
      return err instanceof Error ? err.message : 'Authentication error occurred.';
  }
}

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [profile, setProfile] = useState<UserProfileDoc | null>(null);
  const [subscription, setSubscription] = useState<SubscriptionDoc | null>(null);
  const [providerHealth, setProviderHealth] = useState<ProviderHealthStatus | null>(null);
  const [serverIsAdmin, setServerIsAdmin] = useState(false);
  const [authReady, setAuthReady] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [firestoreNotice, setFirestoreNotice] = useState<string | null>(null);
  const [verificationBannerNotice, setVerificationBannerNotice] = useState<string | null>(null);
  const lastVerificationSentAtRef = useRef<number>(0);
  const profileLoadInFlightRef = useRef<{ uid: string; promise: Promise<void> } | null>(null);

  const fetchProviderHealth = async () => {
    try {
      const res = await fetch('/api/health');
      if (!res.ok) return;
      const data = (await res.json()) as { providers?: ProviderHealthStatus };
      if (data.providers) {
        setProviderHealth(data.providers);
      }
    } catch {
      // Never block app startup if health check is momentarily unreachable
    }
  };

  const checkServerAdminRole = async (fbUser: User) => {
    try {
      const token = await fbUser.getIdToken();
      const res = await fetch('/api/auth/role', {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) {
        setServerIsAdmin(false);
        return;
      }
      const data = (await res.json()) as { isAdmin?: boolean };
      setServerIsAdmin(Boolean(data.isAdmin));
    } catch {
      setServerIsAdmin(false);
    }
  };

  const loadProfileAndSub = async (fbUser: User) => {
    if (profileLoadInFlightRef.current?.uid === fbUser.uid) {
      return profileLoadInFlightRef.current.promise;
    }
    const promise = (async () => {
      try {
        const reachable = await waitForFirestoreReady();
        if (!reachable) return;
        const { profile: loadedProfile, subscription: loadedSub } =
          await ensureUserProfileAndSubscription({
            uid: fbUser.uid,
            email: fbUser.email || '',
            displayName: fbUser.displayName || fbUser.email?.split('@')[0] || 'Analyst',
          });
        setProfile(loadedProfile);
        setSubscription(loadedSub);
      } catch (err) {
        if (isFirestoreOfflineError(err)) {
          console.warn('Firestore unavailable while loading profile:', err instanceof Error ? err.message : err);
        } else {
          console.error('Failed to initialize user profile:', err);
        }
      } finally {
        if (profileLoadInFlightRef.current?.uid === fbUser.uid) {
          profileLoadInFlightRef.current = null;
        }
      }
    })();
    profileLoadInFlightRef.current = { uid: fbUser.uid, promise };
    return promise;
  };

  useEffect(() => {
    const unsubscribeNotice = subscribeFirestoreConnectionError(setFirestoreNotice);
    void testFirestoreConnection();
    void fetchProviderHealth();
    const unsubscribe = onAuthStateChanged(auth, async (fbUser) => {
      setUser(fbUser);
      if (fbUser) {
        await Promise.all([loadProfileAndSub(fbUser), checkServerAdminRole(fbUser)]);
      } else {
        setProfile(null);
        setSubscription(null);
        setServerIsAdmin(false);
      }
      setAuthReady(true);
    });
    return () => {
      unsubscribeNotice();
      unsubscribe();
    };
  }, []);

  // Admin privileges are derived strictly from verified server-side authorization
  // (/api/auth/role). Client-side profile.role is display metadata only and never grants admin access.
  const isAdmin = Boolean(user && user.emailVerified && serverIsAdmin);

  const value: AuthContextValue = {
    user,
    profile,
    subscription,
    providerHealth,
    authReady,
    isAdmin,
    authError,
    firestoreNotice,
    verificationBannerNotice,
    clearAuthError: () => setAuthError(null),
    signInWithGoogle: async () => {
      setAuthError(null);
      try {
        await signInWithPopup(auth, googleProvider);
      } catch (err) {
        const msg = friendlyAuthError(err);
        setAuthError(msg);
        throw new Error(msg);
      }
    },
    signInWithEmail: async (email: string, password: string) => {
      setAuthError(null);
      try {
        await signInWithEmailAndPassword(auth, email.trim(), password);
      } catch (err) {
        const msg = friendlyAuthError(err);
        setAuthError(msg);
        throw new Error(msg);
      }
    },
    registerWithEmail: async (name: string, email: string, password: string) => {
      setAuthError(null);
      setVerificationBannerNotice(null);
      try {
        const cleanEmail = email.trim();
        const cred = await createUserWithEmailAndPassword(auth, cleanEmail, password);
        await updateProfile(cred.user, { displayName: name.trim().slice(0, 120) });
        try {
          await sendEmailVerification(cred.user);
          lastVerificationSentAtRef.current = Date.now();
          setVerificationBannerNotice(
            `Verification email sent to ${cleanEmail}. Please check your inbox and spam folder to verify your account.`,
          );
        } catch (verifyErr) {
          console.warn('Initial verification email could not be sent:', verifyErr);
          const verifyMsg = friendlyAuthError(verifyErr);
          setVerificationBannerNotice(
            `Account created, but the verification email could not be sent automatically (${verifyMsg}). Use "Resend verification email" to try again.`,
          );
        }
        await Promise.all([loadProfileAndSub(cred.user), checkServerAdminRole(cred.user)]);
      } catch (err) {
        const msg = friendlyAuthError(err);
        setAuthError(msg);
        throw new Error(msg);
      }
    },
    resetPassword: async (email: string) => {
      setAuthError(null);
      try {
        await sendPasswordResetEmail(auth, email.trim());
      } catch (err) {
        const msg = friendlyAuthError(err);
        setAuthError(msg);
        throw new Error(msg);
      }
    },
    resendVerificationEmail: async () => {
      if (!auth.currentUser) return;
      if (auth.currentUser.emailVerified) return;

      const cooldownMs = 60_000;
      const elapsed = Date.now() - lastVerificationSentAtRef.current;
      if (lastVerificationSentAtRef.current > 0 && elapsed < cooldownMs) {
        const waitSec = Math.ceil((cooldownMs - elapsed) / 1000);
        throw new Error(
          `Please wait ${waitSec}s before requesting another verification email. Check your inbox and spam folder.`,
        );
      }

      try {
        await sendEmailVerification(auth.currentUser);
        lastVerificationSentAtRef.current = Date.now();
      } catch (err) {
        const code =
          typeof err === 'object' && err !== null && 'code' in err
            ? String((err as { code?: unknown }).code)
            : '';
        if (code === 'auth/too-many-requests') {
          lastVerificationSentAtRef.current = Date.now();
          throw new Error(
            'Too many verification email requests. Please wait a few minutes and check your inbox (including spam).',
          );
        }
        throw new Error(friendlyAuthError(err));
      }
    },
    signOut: async () => {
      await firebaseSignOut(auth);
      setProfile(null);
      setSubscription(null);
      setServerIsAdmin(false);
      setVerificationBannerNotice(null);
    },
    refreshUserData: async () => {
      if (auth.currentUser) {
        await Promise.all([
          loadProfileAndSub(auth.currentUser),
          checkServerAdminRole(auth.currentUser),
        ]);
      }
    },
    retryFirestore: async () => {
      const ok = await retryFirestoreConnection();
      if (ok && auth.currentUser) {
        await loadProfileAndSub(auth.currentUser);
      }
    },
    refreshProviderHealth: fetchProviderHealth,
    getIdToken: async (forceRefresh = false) => {
      if (!auth.currentUser) return null;
      return auth.currentUser.getIdToken(forceRefresh);
    },
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider');
  }
  return ctx;
}
