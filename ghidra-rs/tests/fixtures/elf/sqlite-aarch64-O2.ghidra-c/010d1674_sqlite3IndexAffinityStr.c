
long sqlite3IndexAffinityStr(long param_1,long param_2)

{
  short sVar1;
  byte bVar2;
  long lVar3;
  long lVar4;
  ulong uVar5;
  
  if (*(long *)(param_2 + 0x20) != 0) {
    return *(long *)(param_2 + 0x20);
  }
  lVar4 = *(long *)(param_2 + 0x18);
  lVar3 = sqlite3Malloc((ulong)*(ushort *)(param_2 + 0x60) + 1);
  *(long *)(param_2 + 0x20) = lVar3;
  if (lVar3 == 0) {
    if ((*(char *)(param_1 + 99) == '\0') && (*(char *)(param_1 + 100) == '\0')) {
      *(undefined1 *)(param_1 + 99) = 1;
      if (0 < *(int *)(param_1 + 0xdc)) {
        *(undefined4 *)(param_1 + 400) = 1;
      }
      *(undefined2 *)(param_1 + 0x19c) = 0;
      *(int *)(param_1 + 0x198) = *(int *)(param_1 + 0x198) + 1;
      lVar3 = 0;
      if (*(long *)(param_1 + 0x158) != 0) {
        *(undefined4 *)(*(long *)(param_1 + 0x158) + 0x18) = 7;
      }
    }
    else {
      lVar3 = 0;
    }
  }
  else {
    if (*(short *)(param_2 + 0x60) == 0) {
      uVar5 = 0;
    }
    else {
      uVar5 = 0;
      lVar3 = 8;
      do {
        sVar1 = *(short *)(*(long *)(param_2 + 8) + uVar5 * 2);
        if ((long)sVar1 < 0) {
          if (sVar1 == -1) {
            bVar2 = 0x44;
          }
          else {
            bVar2 = sqlite3ExprAffinity(*(undefined8 *)(*(long *)(param_2 + 0x50) + lVar3));
          }
        }
        else {
          bVar2 = *(byte *)(*(long *)(lVar4 + 8) + (long)sVar1 * 0x10 + 9);
        }
        lVar3 = lVar3 + 0x18;
        if (bVar2 < 0x42) {
          bVar2 = 0x41;
        }
        if (0x42 < bVar2) {
          bVar2 = 0x43;
        }
        *(byte *)(*(long *)(param_2 + 0x20) + uVar5) = bVar2;
        uVar5 = uVar5 + 1;
      } while (uVar5 < *(ushort *)(param_2 + 0x60));
      lVar3 = *(long *)(param_2 + 0x20);
    }
    *(undefined1 *)(lVar3 + uVar5) = 0;
    lVar3 = *(long *)(param_2 + 0x20);
  }
  return lVar3;
}

