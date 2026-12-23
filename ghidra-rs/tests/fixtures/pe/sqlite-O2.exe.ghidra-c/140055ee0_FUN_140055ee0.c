
undefined8 * FUN_140055ee0(ulonglong *param_1,byte *param_2)

{
  byte bVar1;
  ushort uVar2;
  ulonglong uVar3;
  int *piVar4;
  uint uVar5;
  undefined8 *puVar6;
  undefined8 *puVar7;
  longlong lVar8;
  uint *puVar9;
  byte *pbVar10;
  longlong lVar11;
  byte bVar12;
  uint *puVar13;
  longlong lVar14;
  
  if (param_2 == (byte *)0x0) {
    return (undefined8 *)0x0;
  }
  uVar3 = *param_1;
LAB_140055f20:
  bVar12 = *param_2;
  if (bVar12 == 0xaf) {
    bVar12 = param_2[2];
  }
  if (bVar12 < 0xa6) {
    if (bVar12 == 0x24) {
switchD_140055f50_caseD_ad:
      pbVar10 = *(byte **)(param_2 + 0x10);
      goto LAB_140055f14;
    }
    if (bVar12 == 0x4d) goto switchD_140055f50_caseD_a6;
    if (bVar12 != 0x70) goto switchD_140055f50_caseD_a7;
LAB_140055ff1:
    puVar6 = FUN_1400561a0(param_1,(ulonglong)*(byte *)(uVar3 + 0x60),(undefined8 *)0x0,
                           *(byte **)(param_2 + 8));
    goto LAB_140056006;
  }
  switch(bVar12) {
  case 0xa6:
  case 0xa8:
switchD_140055f50_caseD_a6:
    if (*(longlong *)(param_2 + 0x40) == 0) {
      if (bVar12 == 0x70) goto LAB_140055ff1;
      goto switchD_140055f50_caseD_a7;
    }
    lVar11 = (longlong)*(short *)(param_2 + 0x30);
    if (lVar11 < 0) {
      return (undefined8 *)0x0;
    }
    lVar14 = *(longlong *)(*(longlong *)(param_2 + 0x40) + 8);
    uVar2 = *(ushort *)(lVar14 + 0x12 + lVar11 * 0x18);
    if ((uVar2 & 0x200) == 0) {
      puVar6 = *(undefined8 **)(uVar3 + 0x10);
      goto LAB_140056006;
    }
    lVar14 = *(longlong *)(lVar14 + lVar11 * 0x18);
    lVar8 = FUN_1400d1d60(lVar14);
    lVar11 = lVar14 + lVar8;
    if ((uVar2 & 4) != 0) {
      lVar11 = FUN_1400d1d60(lVar11 + 1);
      lVar11 = lVar8 + lVar14 + lVar11 + 1;
    }
    puVar13 = (uint *)(uVar3 + 0x268);
    if (*(longlong *)(uVar3 + 0x278) == 0) {
      puVar9 = (uint *)(uVar3 + 0x26c);
    }
    else {
      bVar12 = *(byte *)(lVar11 + 1);
      if (bVar12 == 0) {
        uVar5 = 0;
      }
      else {
        pbVar10 = (byte *)(lVar11 + 2);
        uVar5 = 0;
        do {
          uVar5 = ((byte)(&DAT_1400fd2b0)[bVar12] + uVar5) * -0x61c8864f;
          bVar12 = *pbVar10;
          pbVar10 = pbVar10 + 1;
        } while (bVar12 != 0);
      }
      puVar13 = (uint *)(*(longlong *)(uVar3 + 0x278) +
                        ((ulonglong)uVar5 % (ulonglong)*puVar13) * 0x10);
      puVar9 = puVar13;
    }
    uVar5 = *puVar9;
    puVar9 = (uint *)&DAT_14011eb38;
    if (uVar5 == 0) goto LAB_14005616f;
    puVar13 = puVar13 + 2;
LAB_140056125:
    puVar13 = *(uint **)puVar13;
    uVar5 = uVar5 - 1;
    lVar14 = 0;
    do {
      bVar12 = *(byte *)(*(longlong *)(puVar13 + 6) + lVar14);
      bVar1 = *(byte *)(lVar11 + 1 + lVar14);
      if (bVar12 == bVar1) {
        if ((ulonglong)bVar12 == 0) {
          puVar9 = puVar13;
          goto LAB_14005616f;
        }
      }
      else if ((&DAT_1400fd2b0)[bVar12] != (&DAT_1400fd2b0)[bVar1]) goto LAB_140056166;
      lVar14 = lVar14 + 1;
    } while( true );
  default:
switchD_140055f50_caseD_a7:
    if ((param_2[5] & 1) == 0) {
      return (undefined8 *)0x0;
    }
    pbVar10 = *(byte **)(param_2 + 0x10);
    if ((pbVar10 == (byte *)0x0) || ((pbVar10[5] & 1) == 0)) {
      piVar4 = *(int **)(param_2 + 0x20);
      if ((piVar4 != (int *)0x0) && ((*(char *)(uVar3 + 99) == '\0' && (0 < (longlong)*piVar4)))) {
        lVar11 = 0;
        do {
          pbVar10 = *(byte **)((longlong)piVar4 + lVar11 + 8);
          if ((pbVar10[5] & 1) != 0) goto LAB_140055f14;
          lVar11 = lVar11 + 0x20;
        } while ((longlong)*piVar4 * 0x20 != lVar11);
      }
      pbVar10 = *(byte **)(param_2 + 0x18);
    }
    break;
  case 0xad:
    goto switchD_140055f50_caseD_ad;
  case 0xb0:
    pbVar10 = *(byte **)(*(longlong *)(param_2 + 0x20) + 8);
  }
LAB_140055f14:
  param_2 = pbVar10;
  if (param_2 == (byte *)0x0) {
    return (undefined8 *)0x0;
  }
  goto LAB_140055f20;
LAB_140056166:
  if (uVar5 == 0) {
LAB_14005616f:
    if (*(longlong *)(puVar9 + 4) == 0) {
      return (undefined8 *)0x0;
    }
    puVar6 = (undefined8 *)
             (*(longlong *)(puVar9 + 4) + (ulonglong)*(byte *)(uVar3 + 0x60) * 0x28 + -0x28);
LAB_140056006:
    if (puVar6 == (undefined8 *)0x0) {
      return (undefined8 *)0x0;
    }
    if (puVar6[3] != 0) {
      return puVar6;
    }
    puVar7 = FUN_1400561a0(param_1,(ulonglong)*(byte *)(*param_1 + 0x60),puVar6,(byte *)*puVar6);
    if (puVar7 == (undefined8 *)0x0) {
      return (undefined8 *)0x0;
    }
    return puVar6;
  }
  goto LAB_140056125;
}

