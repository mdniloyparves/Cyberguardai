import {
  collection,
  deleteDoc,
  doc,
  getDocs,
  limit,
  orderBy,
  query,
  serverTimestamp,
  setDoc,
  Timestamp,
  updateDoc,
  where,
} from 'firebase/firestore';
import {
  validateAstQueryPattern,
  type CoditAuditAstNodeType,
  type CoditAuditComplianceFramework,
  type CoditAuditRuleLanguage,
  type CoditAuditRuleSeverity,
} from '../../shared/coditAudit';
import { db, handleFirestoreError, OperationType } from '../lib/firebase';
import { clampQueryLimit, isMissingIndexError, sortByCreatedAtDesc } from './firestoreService';

export interface CoditAuditComplianceRuleDoc {
  id: string;
  ownerId: string;
  ruleCode: string;
  name: string;
  framework: CoditAuditComplianceFramework;
  controlId: string;
  language: CoditAuditRuleLanguage;
  severity: CoditAuditRuleSeverity;
  astNodeType: CoditAuditAstNodeType;
  astQuery: string;
  remediation: string;
  enabled: boolean;
  createdAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export async function listCoditAuditComplianceRules(
  uid: string,
  maxRows = 100,
): Promise<CoditAuditComplianceRuleDoc[]> {
  const safeLimit = clampQueryLimit(maxRows);
  try {
    const q = query(
      collection(db, 'codit_audit_compliance_rules'),
      where('ownerId', '==', uid),
      orderBy('createdAt', 'desc'),
      limit(safeLimit),
    );
    const snap = await getDocs(q);
    return snap.docs.map((d) => ({
      id: d.id,
      ...(d.data() as Omit<CoditAuditComplianceRuleDoc, 'id'>),
    }));
  } catch (err) {
    if (!isMissingIndexError(err)) {
      handleFirestoreError(err, OperationType.LIST, 'codit_audit_compliance_rules');
    }
    const qFallback = query(
      collection(db, 'codit_audit_compliance_rules'),
      where('ownerId', '==', uid),
      limit(safeLimit),
    );
    const snap = await getDocs(qFallback);
    return sortByCreatedAtDesc(
      snap.docs.map((d) => ({
        id: d.id,
        ...(d.data() as Omit<CoditAuditComplianceRuleDoc, 'id'>),
      })),
    );
  }
}

export async function createCoditAuditComplianceRule(params: {
  ownerId: string;
  ruleCode: string;
  name: string;
  framework: CoditAuditComplianceFramework;
  controlId: string;
  language: CoditAuditRuleLanguage;
  severity: CoditAuditRuleSeverity;
  astNodeType: CoditAuditAstNodeType;
  astQuery: string;
  remediation: string;
}): Promise<CoditAuditComplianceRuleDoc> {
  const cleanName = params.name.trim().slice(0, 120);
  const cleanCode = params.ruleCode
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9_-]/g, '')
    .slice(0, 32);
  const cleanControl = params.controlId.trim().slice(0, 40) || 'CUSTOM';
  const cleanRemediation = params.remediation.trim().slice(0, 600);

  if (!cleanName) throw new Error('Provide a descriptive rule name.');
  if (cleanCode.length < 3) {
    throw new Error('Rule code must contain at least 3 uppercase alphanumeric characters (e.g. SOC2-001).');
  }
  const astCheck = validateAstQueryPattern(params.astNodeType, params.astQuery);
  if (!astCheck.ok || !astCheck.normalized) {
    throw new Error(astCheck.error || 'Enter a valid AST query pattern.');
  }
  if (!cleanRemediation) {
    throw new Error('Provide remediation guidance for developers when this rule triggers.');
  }

  const ref = doc(collection(db, 'codit_audit_compliance_rules'));
  try {
    await setDoc(ref, {
      ownerId: params.ownerId,
      ruleCode: cleanCode,
      name: cleanName,
      framework: params.framework,
      controlId: cleanControl,
      language: params.language,
      severity: params.severity,
      astNodeType: params.astNodeType,
      astQuery: astCheck.normalized,
      remediation: cleanRemediation,
      enabled: true,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, `codit_audit_compliance_rules/${ref.id}`);
  }

  return {
    id: ref.id,
    ownerId: params.ownerId,
    ruleCode: cleanCode,
    name: cleanName,
    framework: params.framework,
    controlId: cleanControl,
    language: params.language,
    severity: params.severity,
    astNodeType: params.astNodeType,
    astQuery: astCheck.normalized,
    remediation: cleanRemediation,
    enabled: true,
    createdAt: Timestamp.now(),
    updatedAt: Timestamp.now(),
  };
}

export async function toggleCoditAuditComplianceRule(id: string, enabled: boolean): Promise<void> {
  try {
    await updateDoc(doc(db, 'codit_audit_compliance_rules', id), {
      enabled,
      updatedAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `codit_audit_compliance_rules/${id}`);
  }
}

export async function deleteCoditAuditComplianceRule(id: string): Promise<void> {
  try {
    await deleteDoc(doc(db, 'codit_audit_compliance_rules', id));
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, `codit_audit_compliance_rules/${id}`);
  }
}
