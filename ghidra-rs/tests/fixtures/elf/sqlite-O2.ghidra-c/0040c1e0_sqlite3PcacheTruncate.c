
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void sqlite3PcacheTruncate(long *param_1,uint param_2)

{
  undefined8 *puVar1;
  long lVar2;
  int iVar3;
  long lVar4;
  
  lVar4 = param_1[8];
  if (lVar4 == 0) {
    return;
  }
  lVar2 = *param_1;
  if (*param_1 != 0) {
    do {
      while (lVar4 = *(long *)(lVar2 + 0x38), *(uint *)(lVar2 + 0x30) <= param_2) {
        lVar2 = lVar4;
        if (lVar4 == 0) goto LAB_0040c23b;
      }
      sqlite3PcacheMakeClean();
      lVar2 = lVar4;
    } while (lVar4 != 0);
LAB_0040c23b:
    lVar4 = param_1[8];
  }
  if (param_2 == 0) {
    iVar3 = 1;
    if ((int)param_1[3] != 0) {
      puVar1 = (undefined8 *)(*DAT_004d9240)(lVar4,1,0);
      if (puVar1 == (undefined8 *)0x0) {
        lVar4 = param_1[8];
      }
      else {
        iVar3 = 2;
        memset((void *)*puVar1,0,(long)*(int *)((long)param_1 + 0x24));
        lVar4 = param_1[8];
      }
    }
  }
  else {
    iVar3 = param_2 + 1;
  }
                    /* WARNING: Could not recover jumptable at 0x0040c24d. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*_DAT_004d9258)(lVar4,iVar3);
  return;
}

