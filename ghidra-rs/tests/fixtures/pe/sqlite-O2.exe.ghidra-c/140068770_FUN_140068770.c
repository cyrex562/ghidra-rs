
ulonglong * FUN_140068770(longlong *param_1,ulonglong *param_2,undefined8 *param_3)

{
  longlong lVar1;
  undefined8 uVar2;
  byte bVar3;
  byte *pbVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  ulonglong uVar7;
  int iVar8;
  byte bVar9;
  ulonglong uVar10;
  
  lVar1 = *param_1;
  if (param_2 == (ulonglong *)0x0) {
    if (lVar1 == 0) {
      param_2 = (ulonglong *)FUN_140002c10(0x10);
    }
    else {
      param_2 = FUN_14001cfd0(lVar1,0x10);
    }
    if (param_2 == (ulonglong *)0x0) {
      return (ulonglong *)0x0;
    }
    *param_2 = 0;
    param_2[1] = 0;
    puVar5 = (undefined8 *)0x0;
  }
  else {
    puVar5 = (undefined8 *)*param_2;
  }
  iVar8 = (int)param_2[1];
  uVar10 = (ulonglong)iVar8;
  if ((uVar10 & uVar10 - 1) != 0) goto LAB_1400687df;
  uVar7 = 0x10;
  if (iVar8 != 0) {
    uVar7 = uVar10 << 5;
  }
  if (puVar5 == (undefined8 *)0x0) {
    puVar6 = FUN_14001cfd0(lVar1,uVar7);
joined_r0x000140068944:
    if (puVar6 == (undefined8 *)0x0) {
      *param_2 = (ulonglong)puVar5;
      goto LAB_140068970;
    }
  }
  else {
    if (*(undefined8 **)(lVar1 + 0x1f0) <= puVar5) {
LAB_140068959:
      puVar6 = FUN_14001d080(lVar1,puVar5,uVar7);
      goto joined_r0x000140068944;
    }
    if (*(undefined8 **)(lVar1 + 0x1e0) <= puVar5) {
      if (uVar7 < 0x81) goto LAB_1400687df;
      goto LAB_140068959;
    }
    if ((puVar5 < *(undefined8 **)(lVar1 + 0x1e8)) || (*(ushort *)(lVar1 + 0x1a6) < uVar7))
    goto LAB_140068959;
LAB_1400687df:
    puVar6 = puVar5;
  }
  puVar6[uVar10 * 2] = 0;
  (puVar6 + uVar10 * 2)[1] = 0;
  *(int *)(param_2 + 1) = (int)param_2[1] + 1;
  *param_2 = (ulonglong)puVar6;
  if (iVar8 < 0) {
LAB_140068970:
    FUN_1400509d0(lVar1,param_2);
    return (ulonglong *)0x0;
  }
  if ((param_3 != (undefined8 *)0x0) &&
     (puVar5 = (undefined8 *)*param_3, puVar5 != (undefined8 *)0x0)) {
    uVar7 = (ulonglong)*(uint *)(param_3 + 1);
    pbVar4 = (byte *)FUN_14001cfd0(lVar1,uVar7 + 1);
    if (pbVar4 != (byte *)0x0) {
      FUN_1400d2d90((undefined8 *)pbVar4,puVar5,uVar7);
      pbVar4[uVar7] = 0;
      bVar9 = *pbVar4;
      if ((char)(&DAT_1400fd560)[bVar9] < '\0') {
        bVar3 = 0x5d;
        if (bVar9 != 0x5b) {
          bVar3 = bVar9;
        }
        iVar8 = 1;
        uVar7 = 0;
        do {
          bVar9 = pbVar4[iVar8];
          if (pbVar4[iVar8] == bVar3) {
            if (pbVar4[(longlong)iVar8 + 1] != bVar3) goto LAB_140068991;
            iVar8 = iVar8 + 1;
            bVar9 = bVar3;
          }
          pbVar4[uVar7] = bVar9;
          uVar7 = uVar7 + 1;
          iVar8 = iVar8 + 1;
        } while( true );
      }
      goto LAB_1400688a2;
    }
  }
  pbVar4 = (byte *)0x0;
LAB_1400688a2:
  *(byte **)(*param_2 + uVar10 * 0x10) = pbVar4;
  if ((pbVar4 != (byte *)0x0) &&
     ((3 < *(byte *)((longlong)param_1 + 0x10c) || (*(byte *)((longlong)param_1 + 0x10c) == 2)))) {
    if (*param_1 == 0) {
      puVar5 = (undefined8 *)FUN_140002c10(0x20);
    }
    else {
      puVar5 = FUN_14001cfd0(*param_1,0x20);
    }
    if (puVar5 != (undefined8 *)0x0) {
      puVar5[1] = 0;
      puVar5[2] = 0;
      puVar5[3] = 0;
      *puVar5 = pbVar4;
      uVar2 = param_3[1];
      puVar5[1] = *param_3;
      puVar5[2] = uVar2;
      puVar5[3] = param_1[0x31];
      param_1[0x31] = (longlong)puVar5;
    }
  }
  return param_2;
LAB_140068991:
  pbVar4[uVar7 & 0xffffffff] = 0;
  goto LAB_1400688a2;
}

