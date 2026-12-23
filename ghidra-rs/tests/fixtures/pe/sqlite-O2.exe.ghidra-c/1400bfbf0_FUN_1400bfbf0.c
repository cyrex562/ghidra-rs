
void FUN_1400bfbf0(longlong param_1)

{
  longlong *plVar1;
  longlong *plVar2;
  longlong lVar3;
  uint uVar4;
  bool bVar5;
  uint uVar6;
  byte *pbVar7;
  byte bVar8;
  byte bVar9;
  uint uVar10;
  byte bVar11;
  bool bVar12;
  
  if ((*(char *)(param_1 + 0x61) != '\0') && (0 < *(int *)(param_1 + 0x28))) {
    uVar6 = *(int *)(param_1 + 0x28) + 1;
    pbVar7 = (byte *)(*(longlong *)(param_1 + 0x20) + 0x10);
    do {
      plVar1 = *(longlong **)(pbVar7 + -8);
      if (plVar1 != (longlong *)0x0) {
        bVar11 = *pbVar7;
        uVar10 = *(uint *)(param_1 + 0x30) & 0x38 | (uint)bVar11;
        plVar2 = (longlong *)plVar1[1];
        plVar2[1] = *plVar1;
        lVar3 = *plVar2;
        if (*(char *)(lVar3 + 0x10) == '\0') {
          uVar4 = bVar11 & 7;
          bVar12 = 2 < uVar4;
          *(bool *)(lVar3 + 0xc) = bVar12;
          *(bool *)(lVar3 + 0xd) = uVar4 == 4;
          *(bool *)(lVar3 + 0xb) = uVar4 == 1;
          if (uVar4 == 1) goto LAB_1400bfc2f;
          if ((uVar10 & 8) == 0) {
            *(undefined1 *)(lVar3 + 0xe) = 2;
            bVar11 = 2;
          }
          else {
            *(undefined1 *)(lVar3 + 0xe) = 3;
            bVar11 = 3;
          }
          bVar5 = false;
        }
        else {
          *(undefined2 *)(lVar3 + 0xb) = 1;
          *(undefined1 *)(lVar3 + 0xd) = 0;
          bVar12 = false;
LAB_1400bfc2f:
          *(undefined1 *)(lVar3 + 0xe) = 0;
          bVar5 = true;
          bVar11 = 0;
        }
        bVar8 = bVar11 * '\x04';
        if (!bVar12) {
          bVar11 = 0;
        }
        bVar9 = 0xc;
        if (bVar5) {
          bVar9 = bVar8;
        }
        if ((uVar10 & 0x10) == 0) {
          bVar9 = bVar8;
        }
        *(byte *)(lVar3 + 0xf) = bVar9 | bVar11;
        *(byte *)(lVar3 + 0x19) = *(byte *)(lVar3 + 0x19) & 0xfe | (uVar10 & 0x20) == 0;
      }
      uVar6 = uVar6 - 1;
      pbVar7 = pbVar7 + 0x20;
    } while (1 < uVar6);
  }
  return;
}

