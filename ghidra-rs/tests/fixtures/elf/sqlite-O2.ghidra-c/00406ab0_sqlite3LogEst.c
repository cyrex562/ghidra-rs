
int sqlite3LogEst(ulong param_1)

{
  long lVar1;
  int iVar2;
  int iVar3;
  uint uVar4;
  
  if (param_1 < 8) {
    if (param_1 < 2) {
      return 0;
    }
    iVar2 = 0x1e;
    do {
      iVar3 = iVar2;
      param_1 = param_1 * 2;
      iVar2 = iVar3 + -10;
    } while (param_1 < 8);
  }
  else {
    lVar1 = 0x3f;
    if (param_1 != 0) {
      for (; param_1 >> lVar1 == 0; lVar1 = lVar1 + -1) {
      }
    }
    uVar4 = (int)lVar1 - 3;
    param_1 = param_1 >> ((byte)uVar4 & 0x3f);
    iVar3 = (uVar4 & 0xff) * 10 + 0x28;
  }
  return iVar3 + -10 + (uint)*(ushort *)(a_58 + (ulong)((uint)param_1 & 7) * 2);
}

