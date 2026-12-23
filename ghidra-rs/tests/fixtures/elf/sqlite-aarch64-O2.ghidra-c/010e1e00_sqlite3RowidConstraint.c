
void sqlite3RowidConstraint(long *param_1,int param_2,undefined8 *param_3)

{
  undefined8 uVar1;
  undefined8 uVar2;
  long lVar3;
  
  if ((long)*(short *)((long)param_3 + 0x34) < 0) {
    uVar1 = sqlite3MPrintf(*param_1,"%s.rowid",*param_3);
    uVar2 = 0xa13;
    lVar3 = param_1[2];
  }
  else {
    uVar1 = sqlite3MPrintf(*param_1,"%s.%s",*param_3,
                           *(undefined8 *)
                            (param_3[1] + (long)*(short *)((long)param_3 + 0x34) * 0x10));
    uVar2 = 0x613;
    lVar3 = param_1[2];
  }
  if (lVar3 == 0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    lVar3 = sqlite3VdbeCreate(param_1);
  }
  if (param_2 == 2) {
    if ((long *)param_1[0x14] != (long *)0x0) {
      param_1 = (long *)param_1[0x14];
    }
    *(undefined1 *)((long)param_1 + 0x21) = 1;
  }
  sqlite3VdbeAddOp4(lVar3,0x45,uVar2,param_2,0,uVar1,0xfffffff9);
  if (0 < (int)*(uint *)(lVar3 + 0x98)) {
    *(undefined2 *)(*(long *)(lVar3 + 0x90) + (ulong)*(uint *)(lVar3 + 0x98) * 0x18 + -0x16) = 2;
  }
  return;
}

