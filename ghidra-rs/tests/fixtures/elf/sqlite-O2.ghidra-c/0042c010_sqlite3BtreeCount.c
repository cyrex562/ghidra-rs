
undefined8 sqlite3BtreeCount(long param_1,long param_2,long *param_3)

{
  char cVar1;
  undefined2 uVar2;
  undefined8 uVar3;
  ushort uVar4;
  int iVar5;
  undefined8 uVar6;
  long lVar7;
  uint uVar8;
  long lVar9;
  
  uVar6 = moveToRoot(param_2);
  iVar5 = (int)uVar6;
  if (iVar5 == 0x10) {
    *param_3 = 0;
  }
  else {
    lVar9 = 0;
    while( true ) {
      if (iVar5 != 0) {
        return uVar6;
      }
      if (*(int *)(param_1 + 400) != 0) break;
      lVar7 = *(long *)(param_2 + 0x88);
      uVar4 = *(ushort *)(lVar7 + 0x18);
      if (*(char *)(lVar7 + 8) == '\0') {
        uVar8 = (uint)*(ushort *)(param_2 + 0x56);
        if (*(char *)(lVar7 + 1) == '\0') {
          lVar9 = (ulong)uVar4 + lVar9;
        }
      }
      else {
        lVar9 = lVar9 + (ulong)uVar4;
        do {
          cVar1 = *(char *)(param_2 + 0x54);
          if (cVar1 == '\0') {
            *param_3 = lVar9;
            uVar6 = moveToRoot(param_2);
            return uVar6;
          }
          *(byte *)(param_2 + 1) = *(byte *)(param_2 + 1) & 0xf9;
          *(undefined2 *)(param_2 + 0x46) = 0;
          uVar2 = *(undefined2 *)(param_2 + 0x58 + (long)(cVar1 + -1) * 2);
          *(char *)(param_2 + 0x54) = cVar1 + -1;
          uVar6 = *(undefined8 *)(param_2 + 0x90 + (long)(char)(cVar1 + -1) * 8);
          uVar3 = *(undefined8 *)(lVar7 + 0x70);
          *(undefined2 *)(param_2 + 0x56) = uVar2;
          *(undefined8 *)(param_2 + 0x88) = uVar6;
          sqlite3PagerUnrefNotNull(uVar3);
          lVar7 = *(long *)(param_2 + 0x88);
          uVar4 = *(ushort *)(lVar7 + 0x18);
        } while (uVar4 <= *(ushort *)(param_2 + 0x56));
        uVar8 = *(ushort *)(param_2 + 0x56) + 1;
        *(short *)(param_2 + 0x56) = (short)uVar8;
      }
      if ((ushort)uVar8 == uVar4) {
        uVar8 = *(uint *)(*(long *)(lVar7 + 0x50) + 8 + (ulong)*(byte *)(lVar7 + 9));
        uVar6 = moveToChild(param_2,uVar8 >> 0x18 | (uVar8 & 0xff0000) >> 8 | (uVar8 & 0xff00) << 8
                                    | uVar8 << 0x18);
      }
      else {
        uVar4 = *(ushort *)(*(long *)(lVar7 + 0x60) + (ulong)(uVar8 * 2 & 0x1fffe));
        uVar8 = *(uint *)(*(long *)(lVar7 + 0x50) +
                         (ulong)((uVar4 << 8 | uVar4 >> 8) & *(ushort *)(lVar7 + 0x1a)));
        uVar6 = moveToChild(param_2,uVar8 >> 0x18 | (uVar8 & 0xff0000) >> 8 | (uVar8 & 0xff00) << 8
                                    | uVar8 << 0x18);
      }
      iVar5 = (int)uVar6;
    }
  }
  return 0;
}

