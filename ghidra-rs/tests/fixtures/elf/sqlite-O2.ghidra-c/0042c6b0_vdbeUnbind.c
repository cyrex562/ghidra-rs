
undefined8 vdbeUnbind(long *param_1,int param_2)

{
  uint uVar1;
  undefined8 uVar2;
  uint uVar3;
  long lVar4;
  long lVar5;
  
  if (param_1 == (long *)0x0) {
    sqlite3_log(0x15,"API called with NULL prepared statement");
  }
  else {
    lVar5 = *param_1;
    if (lVar5 != 0) {
      if ((*(int *)((long)param_1 + 0x24) == 0x2df20da3) && (*(int *)((long)param_1 + 0x34) < 0)) {
        if ((param_2 < 1) || ((short)param_1[4] < param_2)) {
          *(undefined4 *)(lVar5 + 0x50) = 0x19;
          sqlite3ErrorFinish(lVar5,0x19);
          return 0x19;
        }
        param_2 = param_2 + -1;
        lVar4 = (long)param_2 * 0x38 + param_1[0x11];
        if (((*(byte *)(lVar4 + 9) & 0x24) != 0) || (*(int *)(lVar4 + 0x20) != 0)) {
          vdbeMemClear(lVar4);
          lVar5 = *param_1;
        }
        *(undefined2 *)(lVar4 + 8) = 1;
        uVar1 = *(uint *)((long)param_1 + 0x11c);
        *(undefined4 *)(lVar5 + 0x50) = 0;
        if (uVar1 != 0) {
          uVar3 = 1 << ((byte)param_2 & 0x1f);
          if (0x1e < param_2) {
            uVar3 = 0x80000000;
          }
          if ((uVar1 & uVar3) != 0) {
            *(byte *)((long)param_1 + 0xce) = *(byte *)((long)param_1 + 0xce) & 0xfc | 1;
          }
        }
        return 0;
      }
      *(undefined4 *)(lVar5 + 0x50) = 0x15;
      sqlite3ErrorFinish(lVar5,0x15);
      sqlite3_log(0x15,"bind on a busy prepared statement: [%s]",param_1[0x1f]);
      uVar2 = 0x14f16;
      goto LAB_0042c7d1;
    }
    sqlite3_log(0x15,"API called with finalized prepared statement");
  }
  uVar2 = 0x14f0e;
LAB_0042c7d1:
  sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",uVar2,
              "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
  return 0x15;
}

