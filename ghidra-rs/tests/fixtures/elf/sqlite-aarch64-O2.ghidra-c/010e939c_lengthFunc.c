
void lengthFunc(long *param_1,undefined8 param_2,undefined8 *param_3)

{
  ushort uVar1;
  byte bVar2;
  bool bVar3;
  int iVar4;
  undefined2 uVar5;
  int *piVar6;
  byte *pbVar7;
  byte *pbVar8;
  byte bVar9;
  
  piVar6 = (int *)*param_3;
  uVar1 = *(ushort *)(piVar6 + 2);
  bVar9 = sqlite3_value_type_aType[(ulong)uVar1 & 0x3f];
  if (bVar9 - 1 < 2) {
LAB_010e93dc:
    if (((uVar1 >> 1 & 1) == 0) || (*(char *)((long)piVar6 + 10) != '\x01')) {
      if ((uVar1 >> 4 & 1) == 0) {
        if ((uVar1 & 1) == 0) {
          iVar4 = valueBytes(piVar6,1);
        }
        else {
          iVar4 = 0;
        }
      }
      else {
        iVar4 = piVar6[3];
        if ((uVar1 >> 0xe & 1) != 0) {
          iVar4 = *piVar6 + iVar4;
        }
      }
    }
    else {
      iVar4 = piVar6[3];
    }
    param_1 = (long *)*param_1;
    uVar1 = *(ushort *)(param_1 + 1);
  }
  else {
    if (bVar9 != 3) {
      if (bVar9 != 4) {
        param_1 = (long *)*param_1;
        if ((*(ushort *)(param_1 + 1) & 0x2400) != 0) {
          vdbeMemClearExternAndSetNull();
          return;
        }
        uVar5 = 1;
        goto LAB_010e9530;
      }
      goto LAB_010e93dc;
    }
    if ((((uVar1 ^ 0xffff) & 0x202) == 0) && (*(char *)((long)piVar6 + 10) == '\x01')) {
      pbVar7 = *(byte **)(piVar6 + 4);
    }
    else {
      if ((uVar1 & 1) != 0) {
        return;
      }
      pbVar7 = (byte *)valueToText(piVar6,1);
    }
    if (pbVar7 == (byte *)0x0) {
      return;
    }
    bVar9 = *pbVar7;
    pbVar8 = pbVar7;
    if (bVar9 != 0) {
      do {
        pbVar7 = pbVar7 + 1;
        bVar2 = *pbVar7;
        bVar3 = 0xbf < bVar9;
        bVar9 = bVar2;
        if ((bVar3) && ((char)bVar2 < -0x40)) {
          do {
            pbVar7 = pbVar7 + 1;
            bVar9 = *pbVar7;
            pbVar8 = pbVar8 + 1;
          } while ((char)bVar9 < -0x40);
        }
      } while (bVar9 != 0);
    }
    param_1 = (long *)*param_1;
    iVar4 = (int)pbVar7 - (int)pbVar8;
    uVar1 = *(ushort *)(param_1 + 1);
  }
  if ((uVar1 & 0x2400) != 0) {
    vdbeReleaseAndSetInt64();
    return;
  }
  *param_1 = (long)iVar4;
  uVar5 = 4;
LAB_010e9530:
  *(undefined2 *)(param_1 + 1) = uVar5;
  return;
}

