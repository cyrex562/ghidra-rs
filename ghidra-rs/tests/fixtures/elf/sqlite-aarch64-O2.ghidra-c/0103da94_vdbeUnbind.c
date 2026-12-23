
undefined8 vdbeUnbind(long *param_1,uint param_2)

{
  undefined4 uVar1;
  uint uVar2;
  uint uVar3;
  char *pcVar4;
  long lVar5;
  long lVar6;
  
  if (param_1 == (long *)0x0) {
    pcVar4 = "API called with NULL prepared statement";
  }
  else {
    lVar5 = *param_1;
    if (lVar5 != 0) {
      if ((*(int *)((long)param_1 + 0x24) == 0x2df20da3) && (*(int *)((long)param_1 + 0x34) < 0)) {
        if (((int)param_2 < 1) || ((int)(short)param_1[4] < (int)param_2)) {
          *(undefined4 *)(lVar5 + 0x50) = 0x19;
          sqlite3ErrorFinish(lVar5,0x19);
          return 0x19;
        }
        lVar6 = param_1[0x11] + (ulong)(param_2 - 1) * 0x38;
        if (((*(ushort *)(lVar6 + 8) & 0x2400) != 0) || (*(int *)(lVar6 + 0x20) != 0)) {
          vdbeMemClear(lVar6);
          lVar5 = *param_1;
        }
        uVar3 = *(uint *)((long)param_1 + 0x11c);
        *(undefined4 *)(lVar5 + 0x50) = 0;
        *(undefined2 *)(lVar6 + 8) = 1;
        if (uVar3 != 0) {
          uVar2 = 0x80000000;
          if (param_2 < 0x20) {
            uVar2 = 1 << (ulong)(param_2 - 1 & 0x1f);
          }
          if ((uVar3 & uVar2) != 0) {
            *(ushort *)((long)param_1 + 0xce) = *(ushort *)((long)param_1 + 0xce) & 0xfffc | 1;
            return 0;
          }
        }
        return 0;
      }
      *(undefined4 *)(lVar5 + 0x50) = 0x15;
      sqlite3ErrorFinish(lVar5,0x15);
      sqlite3_log(0x15,"bind on a busy prepared statement: [%s]",param_1[0x1f]);
      uVar1 = 0x14f16;
      goto LAB_0103db68;
    }
    pcVar4 = "API called with finalized prepared statement";
  }
  sqlite3_log(0x15,pcVar4);
  uVar1 = 0x14f0e;
LAB_0103db68:
  sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",uVar1,&DAT_01004379);
  return 0x15;
}

