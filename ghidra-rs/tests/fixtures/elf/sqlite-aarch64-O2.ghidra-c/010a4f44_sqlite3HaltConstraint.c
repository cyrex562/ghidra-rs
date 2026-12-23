
void sqlite3HaltConstraint
               (long *param_1,undefined4 param_2,int param_3,undefined8 param_4,char param_5,
               ushort param_6)

{
  long lVar1;
  
  lVar1 = param_1[2];
  if (lVar1 == 0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    lVar1 = sqlite3VdbeCreate(param_1);
  }
  if (param_3 == 2) {
    if ((long *)param_1[0x14] != (long *)0x0) {
      param_1 = (long *)param_1[0x14];
    }
    *(undefined1 *)((long)param_1 + 0x21) = 1;
  }
  sqlite3VdbeAddOp4(lVar1,0x45,param_2,param_3,0,param_4,(int)param_5);
  if (0 < (int)*(uint *)(lVar1 + 0x98)) {
    *(ushort *)(*(long *)(lVar1 + 0x90) + (ulong)*(uint *)(lVar1 + 0x98) * 0x18 + -0x16) =
         param_6 & 0xff;
  }
  return;
}

