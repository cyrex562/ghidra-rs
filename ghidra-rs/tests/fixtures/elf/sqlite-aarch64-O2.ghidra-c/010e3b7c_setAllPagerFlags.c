
void setAllPagerFlags(long param_1)

{
  bool bVar1;
  byte bVar2;
  byte bVar3;
  uint uVar4;
  bool bVar5;
  uint uVar6;
  uint uVar7;
  byte *pbVar8;
  byte bVar9;
  long *plVar10;
  long lVar11;
  
  if ((*(char *)(param_1 + 0x61) != '\0') && (0 < *(int *)(param_1 + 0x28))) {
    uVar7 = *(int *)(param_1 + 0x28) + 1;
    pbVar8 = (byte *)(*(long *)(param_1 + 0x20) + 0x10);
    do {
      plVar10 = *(long **)(pbVar8 + -8);
      if (plVar10 != (long *)0x0) {
        bVar9 = *pbVar8;
        lVar11 = *(long *)plVar10[1];
        uVar4 = *(uint *)(param_1 + 0x30) & 0x38 | (uint)bVar9;
        ((long *)plVar10[1])[1] = *plVar10;
        if (*(char *)(lVar11 + 0x10) == '\0') {
          uVar6 = bVar9 & 7;
          bVar1 = 2 < uVar6;
          *(bool *)(lVar11 + 0xc) = bVar1;
          *(bool *)(lVar11 + 0xd) = uVar6 == 4;
          *(bool *)(lVar11 + 0xb) = uVar6 == 1;
          if (uVar6 == 1) goto LAB_010e3bb4;
          bVar5 = false;
          if ((uVar4 >> 3 & 1) == 0) {
            bVar9 = 2;
          }
          else {
            bVar9 = 3;
          }
          *(byte *)(lVar11 + 0xe) = bVar9;
        }
        else {
          bVar1 = false;
          *(undefined2 *)(lVar11 + 0xb) = 1;
          *(undefined1 *)(lVar11 + 0xd) = 0;
LAB_010e3bb4:
          bVar9 = 0;
          *(undefined1 *)(lVar11 + 0xe) = 0;
          bVar5 = true;
        }
        bVar3 = 0;
        if (bVar1) {
          bVar3 = bVar9;
        }
        bVar9 = bVar9 << 2;
        if ((uVar4 & 0x10) == 0) {
          bVar5 = true;
        }
        bVar2 = *(byte *)(lVar11 + 0x19) & 0xfe;
        if (!bVar5) {
          bVar9 = 0xc;
        }
        if ((uVar4 & 0x20) == 0) {
          bVar2 = bVar2 + 1;
        }
        *(byte *)(lVar11 + 0xf) = bVar9 | bVar3;
        *(byte *)(lVar11 + 0x19) = bVar2;
      }
      uVar7 = uVar7 - 1;
      pbVar8 = pbVar8 + 0x20;
    } while (1 < uVar7);
  }
  return;
}

