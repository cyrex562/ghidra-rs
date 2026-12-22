
void sqlite3BtreeSetCacheSize_isra_0(long param_1,long *param_2,ulong param_3)

{
  long lVar1;
  code *UNRECOVERED_JUMPTABLE;
  ulong uVar2;
  int iVar3;
  
  UNRECOVERED_JUMPTABLE = DAT_004d9230;
  iVar3 = (int)param_3;
  param_2[1] = param_1;
  lVar1 = *(long *)(*param_2 + 0x118);
  *(int *)(lVar1 + 0x1c) = iVar3;
  uVar2 = param_3 & 0xffffffff;
  if (iVar3 < 0) {
    uVar2 = ((long)iVar3 * -0x400) / (long)(*(int *)(lVar1 + 0x28) + *(int *)(lVar1 + 0x24));
    param_3 = 1000000000;
    if ((long)uVar2 < 0x3b9aca01) {
      param_3 = uVar2;
    }
    uVar2 = param_3;
  }
                    /* WARNING: Could not recover jumptable at 0x0040b15c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)(*(undefined8 *)(lVar1 + 0x40),uVar2,param_3,lVar1,UNRECOVERED_JUMPTABLE);
  return;
}

