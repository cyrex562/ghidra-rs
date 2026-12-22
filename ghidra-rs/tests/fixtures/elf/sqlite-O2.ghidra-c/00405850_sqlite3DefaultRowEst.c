
void sqlite3DefaultRowEst(long param_1)

{
  ushort uVar1;
  undefined4 uVar2;
  short *psVar3;
  ushort uVar4;
  ulong uVar5;
  ulong uVar6;
  short sVar7;
  uint uVar8;
  long lVar9;
  uint uVar10;
  
  uVar4 = *(ushort *)(param_1 + 0x5e);
  psVar3 = *(short **)(param_1 + 0x10);
  if (5 < uVar4) {
    uVar4 = 5;
  }
  sVar7 = *(short *)(*(long *)(param_1 + 0x18) + 0x3a);
  if (sVar7 < 99) {
    sVar7 = 99;
    *(undefined2 *)(*(long *)(param_1 + 0x18) + 0x3a) = 99;
  }
  if (*(long *)(param_1 + 0x48) != 0) {
    sVar7 = sVar7 + -10;
  }
  uVar6 = (ulong)uVar4;
  uVar5 = uVar6 * 2;
  *psVar3 = sVar7;
  uVar8 = (uint)uVar5;
  if (uVar8 < 8) {
    if ((uVar5 & 4) == 0) {
      if ((uVar8 != 0) && (*(undefined1 *)(psVar3 + 1) = 0x21, (uVar5 & 2) != 0)) {
        psVar3[uVar6] = *(short *)(x_55 + uVar5 + 0x1e);
      }
    }
    else {
      uVar2 = *(undefined4 *)(x_55 + uVar5 + 0x1c);
      psVar3[1] = 0x21;
      psVar3[2] = 0x20;
      *(undefined4 *)(psVar3 + (uVar6 - 1)) = uVar2;
    }
  }
  else {
    psVar3[1] = 0x21;
    psVar3[2] = 0x20;
    psVar3[3] = 0x1e;
    psVar3[4] = 0x1c;
    *(undefined8 *)(psVar3 + (uVar6 - 3)) = *(undefined8 *)(x_55 + uVar5 + 0x18);
    lVar9 = (long)psVar3 + (2 - ((ulong)(psVar3 + 5) & 0xfffffffffffffff8));
    uVar8 = (int)lVar9 + uVar8 & 0xfffffff8;
    if (7 < uVar8) {
      uVar10 = 0;
      do {
        uVar5 = (ulong)uVar10;
        uVar10 = uVar10 + 8;
        *(undefined8 *)(((ulong)(psVar3 + 5) & 0xfffffffffffffff8) + uVar5) =
             *(undefined8 *)((long)&aVal_57 + (uVar5 - lVar9));
      } while (uVar10 < uVar8);
    }
  }
  uVar1 = *(ushort *)(param_1 + 0x5e);
  uVar4 = uVar4 + 1;
  if (uVar4 <= uVar1) {
    uVar5 = (ulong)uVar4;
    do {
      psVar3[(uVar6 + uVar5 + 1) - (ulong)uVar4] = 0x17;
      uVar1 = *(ushort *)(param_1 + 0x5e);
      uVar5 = uVar5 + 1;
    } while ((int)uVar5 <= (int)(uint)uVar1);
  }
  if (*(char *)(param_1 + 0x62) != '\0') {
    psVar3[uVar1] = 0;
  }
  return;
}

