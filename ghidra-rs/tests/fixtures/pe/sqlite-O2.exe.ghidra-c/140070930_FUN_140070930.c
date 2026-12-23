
void FUN_140070930(ulonglong *param_1,undefined8 *param_2,undefined8 *param_3)

{
  undefined8 *puVar1;
  longlong lVar2;
  bool bVar3;
  byte bVar4;
  ulonglong uVar5;
  byte *pbVar6;
  longlong *plVar7;
  longlong *plVar8;
  longlong lVar9;
  longlong *plVar10;
  int iVar11;
  byte bVar12;
  ulonglong *puVar13;
  uint uVar14;
  uint uVar15;
  
  plVar8 = (longlong *)*param_1;
  if (*(char *)((longlong)plVar8 + 0xc5) == '\0') {
    uVar14 = *(uint *)((longlong)plVar8 + 0x2c);
    lVar9 = *(longlong *)(plVar8[4] + 0x18);
    *(undefined1 *)(plVar8 + 0xc) = *(undefined1 *)(lVar9 + 0x71);
    if (((*(byte *)(lVar9 + 0x72) & 1) == 0) &&
       (uVar15 = FUN_140043ae0(plVar8,0,param_1 + 1,(longlong *)0x0), uVar15 != 0)) {
LAB_140070a28:
      *(uint *)(param_1 + 3) = uVar15;
      *(int *)(param_1 + 6) = (int)param_1[6] + 1;
      return;
    }
    uVar5 = (ulonglong)(int)plVar8[5];
    if (1 < (longlong)uVar5) {
      lVar9 = uVar5 * 0x20 + -8;
      do {
        if (((*(byte *)(*(longlong *)(plVar8[4] + lVar9) + 0x72) & 1) == 0) &&
           (uVar15 = FUN_140043ae0(plVar8,(ulonglong)((int)uVar5 - 1),param_1 + 1,(longlong *)0x0),
           uVar15 != 0)) goto LAB_140070a28;
        lVar9 = lVar9 + -0x20;
        bVar3 = 2 < uVar5;
        uVar5 = uVar5 - 1;
      } while (bVar3);
    }
    if ((uVar14 & 1) == 0) {
      *(byte *)((longlong)plVar8 + 0x2c) = *(byte *)((longlong)plVar8 + 0x2c) & 0xfe;
    }
    if (*(char *)((longlong)plVar8 + 0x6b) != '\0') {
      *(byte *)((longlong)plVar8 + 0x2c) = *(byte *)((longlong)plVar8 + 0x2c) | 0x10;
    }
  }
  if (param_2 == (undefined8 *)0x0) {
    if ((0 < (int)plVar8[5]) && (FUN_1400c23a0(param_1,0), 2 < (int)plVar8[5])) {
      uVar14 = 2;
      do {
        FUN_1400c23a0(param_1,uVar14);
        uVar14 = uVar14 + 1;
      } while ((int)uVar14 < (int)plVar8[5]);
    }
    goto LAB_140070daf;
  }
  if (*(int *)(param_3 + 1) == 0) {
    uVar5 = FUN_140080e80((longlong)plVar8,param_2);
    if (-1 < (int)(uint)uVar5) {
      FUN_1400c23a0(param_1,(uint)uVar5);
      goto LAB_140070daf;
    }
    if (*(int *)(param_3 + 1) != 0) goto LAB_14007096e;
    lVar9 = 0;
    param_3 = param_2;
  }
  else {
LAB_14007096e:
    if (*(char *)(*param_1 + 0xc5) != '\0') {
      FUN_1400117e0((longlong *)param_1);
      goto LAB_140070daf;
    }
    uVar5 = FUN_140080e80(*param_1,param_2);
    if ((int)uVar5 < 0) {
      FUN_1400117e0((longlong *)param_1);
      goto LAB_140070daf;
    }
    if (*(int *)(param_3 + 1) == 0) {
      lVar9 = 0;
    }
    else {
      lVar9 = *(longlong *)(plVar8[4] + (uVar5 & 0xffffffff) * 0x20);
    }
  }
  puVar1 = (undefined8 *)*param_3;
  if (puVar1 == (undefined8 *)0x0) goto LAB_140070daf;
  uVar5 = (ulonglong)*(uint *)(param_3 + 1);
  pbVar6 = (byte *)FUN_14001cfd0((longlong)plVar8,uVar5 + 1);
  if (pbVar6 == (byte *)0x0) goto LAB_140070daf;
  FUN_1400d2d90((undefined8 *)pbVar6,puVar1,uVar5);
  pbVar6[uVar5] = 0;
  bVar12 = *pbVar6;
  if ((char)(&DAT_1400fd560)[bVar12] < '\0') {
    bVar4 = 0x5d;
    if (bVar12 != 0x5b) {
      bVar4 = bVar12;
    }
    iVar11 = 1;
    uVar5 = 0;
    do {
      bVar12 = pbVar6[iVar11];
      if (pbVar6[iVar11] == bVar4) {
        if (pbVar6[(longlong)iVar11 + 1] != bVar4) goto LAB_140070b9b;
        iVar11 = iVar11 + 1;
        bVar12 = bVar4;
      }
      pbVar6[uVar5] = bVar12;
      uVar5 = uVar5 + 1;
      iVar11 = iVar11 + 1;
    } while( true );
  }
LAB_140070ba1:
  plVar7 = (longlong *)FUN_14004f0d0((longlong)plVar8,pbVar6,lVar9);
  if (plVar7 == (longlong *)0x0) {
    plVar7 = (longlong *)FUN_140011020((longlong *)param_1,0,pbVar6,lVar9);
    if (plVar7 != (longlong *)0x0) {
      FUN_1400c2500(param_1,plVar7,(longlong *)0x0);
    }
  }
  else {
    puVar1 = (undefined8 *)plVar7[3];
    lVar9 = puVar1[0xc];
    if (lVar9 == 0) {
      uVar14 = 0xffff8000;
    }
    else {
      plVar10 = (longlong *)(*(longlong *)(*param_1 + 0x20) + 0x18);
      uVar14 = 0xffffffff;
      do {
        uVar14 = uVar14 + 1;
        lVar2 = *plVar10;
        plVar10 = plVar10 + 4;
      } while (lVar2 != lVar9);
    }
    puVar13 = (ulonglong *)param_1[0x14];
    if ((ulonglong *)param_1[0x14] == (ulonglong *)0x0) {
      puVar13 = param_1;
    }
    uVar15 = 1 << ((byte)uVar14 & 0x1f);
    if (((*(uint *)((longlong)puVar13 + 0x74) >> (uVar14 & 0x1f) & 1) == 0) &&
       (*(uint *)((longlong)puVar13 + 0x74) = *(uint *)((longlong)puVar13 + 0x74) | uVar15,
       uVar14 == 1)) {
      FUN_140020ab0((longlong *)puVar13);
    }
    *(uint *)(puVar13 + 0xe) = (uint)puVar13[0xe] | uVar15;
    iVar11 = *(int *)((longlong)param_1 + 0x34);
    *(int *)((longlong)param_1 + 0x34) = iVar11 + 3;
    FUN_1400c2680((longlong *)param_1,uVar14,iVar11,*plVar7);
    FUN_1400c2ab0(param_1,puVar1,plVar7,iVar11,(int)param_1[7] + 1,
                  *(int *)((longlong)param_1 + 0x34));
    plVar7 = (longlong *)param_1[2];
    if (plVar7 == (longlong *)0x0) {
      if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
        *(undefined1 *)((longlong)param_1 + 0x23) = 1;
      }
      plVar7 = FUN_1400119b0((longlong *)param_1);
      if (plVar7 == (longlong *)0x0) goto LAB_140070d2b;
    }
    iVar11 = (int)plVar7[0x13];
    lVar9 = (longlong)iVar11;
    if (iVar11 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar11 + 1;
      lVar2 = plVar7[0x12];
      *(undefined4 *)(lVar2 + lVar9 * 0x18) = 0x94;
      *(uint *)(lVar2 + 4 + lVar9 * 0x18) = uVar14;
      puVar1 = (undefined8 *)(lVar2 + 8 + lVar9 * 0x18);
      *puVar1 = 0;
      puVar1[1] = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x94,uVar14,0,0);
    }
  }
LAB_140070d2b:
  if (plVar8[0x60] != 0) {
    FUN_14001cf80((longlong)plVar8,(ulonglong)pbVar6);
    goto LAB_140070daf;
  }
  if (pbVar6 < (byte *)plVar8[0x3e]) {
    if ((byte *)plVar8[0x3c] <= pbVar6) {
      *(longlong *)pbVar6 = plVar8[0x3b];
      plVar8[0x3b] = (longlong)pbVar6;
      goto LAB_140070daf;
    }
    if ((byte *)plVar8[0x3d] <= pbVar6) {
      *(longlong *)pbVar6 = plVar8[0x39];
      plVar8[0x39] = (longlong)pbVar6;
      goto LAB_140070daf;
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar11 = (*DAT_14011ca60)(pbVar6);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar11;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(pbVar6);
LAB_140070daf:
  if (*(char *)((longlong)plVar8 + 0x6c) == '\0') {
    plVar8 = (longlong *)param_1[2];
    if (plVar8 == (longlong *)0x0) {
      if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
        *(undefined1 *)((longlong)param_1 + 0x23) = 1;
      }
      plVar8 = FUN_1400119b0((longlong *)param_1);
      if (plVar8 == (longlong *)0x0) {
        return;
      }
    }
    iVar11 = (int)plVar8[0x13];
    lVar9 = (longlong)iVar11;
    if (iVar11 < *(int *)((longlong)plVar8 + 0x9c)) {
      *(int *)(plVar8 + 0x13) = iVar11 + 1;
      lVar2 = plVar8[0x12];
      *(undefined1 *)(lVar2 + lVar9 * 0x18) = 0xa4;
      puVar1 = (undefined8 *)(lVar2 + 1 + lVar9 * 0x18);
      *puVar1 = 0;
      puVar1[1] = 0;
      *(undefined8 *)(lVar2 + 0x10 + lVar9 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar8,0xa4,0,0,0);
    }
  }
  return;
LAB_140070b9b:
  pbVar6[uVar5 & 0xffffffff] = 0;
  goto LAB_140070ba1;
}

