
void sqlite3BtreeSetCacheSize(long *param_1,int param_2)

{
  long lVar1;
  long *plVar2;
  long lVar3;
  code *UNRECOVERED_JUMPTABLE_00;
  long lVar4;
  
  UNRECOVERED_JUMPTABLE_00 = DAT_01118618;
  plVar2 = (long *)param_1[1];
  plVar2[1] = *param_1;
  lVar4 = *(long *)(*plVar2 + 0x118);
  *(int *)(lVar4 + 0x1c) = param_2;
  if (-1 < param_2) {
                    /* WARNING: Could not recover jumptable at 0x01050550. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*UNRECOVERED_JUMPTABLE_00)();
    return;
  }
  lVar1 = (long)*(int *)(lVar4 + 0x28) + (long)*(int *)(lVar4 + 0x24);
  lVar3 = 0;
  if (lVar1 != 0) {
    lVar3 = ((long)param_2 * -0x400) / lVar1;
  }
  if (999999999 < lVar3) {
    lVar3 = 1000000000;
  }
                    /* WARNING: Could not recover jumptable at 0x01050578. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE_00)(*(undefined8 *)(lVar4 + 0x40),lVar3);
  return;
}

