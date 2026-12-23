
void FUN_1400c7f30(longlong *param_1,int param_2,longlong *param_3,longlong param_4)

{
  undefined4 *puVar1;
  undefined4 uVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  ulonglong *puVar6;
  undefined8 uVar7;
  ulonglong uVar8;
  undefined8 *puVar9;
  ulonglong *puVar10;
  longlong *plVar11;
  ulonglong uVar12;
  longlong lVar13;
  uint uVar14;
  
  plVar11 = (longlong *)0xaaaaaaaaaaaaaaaa;
  if ((0xaaaaaaaaaaaaaaaaU >> ((ulonglong)*(uint *)(*param_3 + 8) & 0x3f) & 1) != 0) {
    return;
  }
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    puVar6 = (ulonglong *)FUN_14000e330((longlong)param_1,0x30);
  }
  else {
    puVar6 = *(ulonglong **)(param_1[2] + 0x10);
  }
  if (puVar6 == (ulonglong *)0x0) {
    return;
  }
  iVar3 = *(int *)((longlong)puVar6 + 0x14);
  *(undefined4 *)((longlong)puVar6 + 0x14) = *(undefined4 *)(*(longlong *)(*param_1 + 0x28) + 0x88);
  if (param_2 == 1) {
    if (iVar3 == 0) {
      *(undefined4 *)((longlong)puVar6 + 0x24) = 1;
    }
    else {
      iVar3 = 1;
      if (((ulonglong)(uint)puVar6[3] + 1 < (ulonglong)(uint)puVar6[2]) ||
         (iVar3 = FUN_140005910((longlong *)puVar6,1), 0 < iVar3)) {
        uVar4 = iVar3 + 1;
        do {
          uVar8 = puVar6[3];
          *(uint *)(puVar6 + 3) = (uint)uVar8 + 1;
          *(undefined1 *)(puVar6[1] + (ulonglong)(uint)uVar8) = 0x2c;
          uVar4 = uVar4 - 1;
        } while (1 < uVar4);
      }
    }
    goto LAB_1400c8184;
  }
  puVar10 = (ulonglong *)param_3[1];
  if (iVar3 == 0) {
    uVar8 = puVar10[1];
    if (((uVar8 & 2) == 0) || (*(char *)((longlong)puVar10 + 10) != '\x01')) {
      if ((uVar8 & 0x10) == 0) {
        iVar3 = 0;
        if ((uVar8 & 1) == 0) {
          iVar3 = FUN_1400330e0(puVar10,1);
        }
      }
      else {
        iVar3 = *(int *)((longlong)puVar10 + 0xc);
        if ((uVar8 & 0x4000) != 0) {
          iVar3 = iVar3 + (int)*puVar10;
        }
      }
    }
    else {
      iVar3 = *(int *)((longlong)puVar10 + 0xc);
    }
    *(int *)((longlong)puVar6 + 0x24) = iVar3;
    goto LAB_1400c8184;
  }
  if (((~(uint)puVar10[1] & 0x202) == 0) && (*(char *)((longlong)puVar10 + 10) == '\x01')) {
    puVar9 = (undefined8 *)puVar10[2];
  }
  else if (((uint)puVar10[1] & 1) == 0) {
    puVar9 = (undefined8 *)FUN_140033110(puVar10,1);
    puVar10 = (ulonglong *)param_3[1];
  }
  else {
    puVar9 = (undefined8 *)0x0;
  }
  uVar8 = puVar10[1];
  if (((uVar8 & 2) == 0) || (*(char *)((longlong)puVar10 + 10) != '\x01')) {
    if ((uVar8 & 0x10) == 0) {
      uVar4 = 0;
      if ((uVar8 & 1) == 0) {
        uVar4 = FUN_1400330e0(puVar10,1);
      }
    }
    else {
      uVar4 = *(uint *)((longlong)puVar10 + 0xc);
      if ((uVar8 & 0x4000) != 0) {
        uVar4 = uVar4 + (int)*puVar10;
      }
    }
  }
  else {
    uVar4 = *(uint *)((longlong)puVar10 + 0xc);
  }
  uVar14 = 0;
  if (puVar9 != (undefined8 *)0x0) {
    puVar10 = (ulonglong *)(ulonglong)(uint)puVar6[3];
    uVar5 = (uint)puVar6[3] + uVar4;
    if (uVar5 < (uint)puVar6[2]) {
      if (uVar4 == 0) goto LAB_1400c80fc;
      *(uint *)(puVar6 + 3) = uVar5;
      puVar10 = (ulonglong *)((longlong)puVar10 + puVar6[1]);
      plVar11 = (longlong *)(longlong)(int)uVar4;
      FUN_1400d2d90(puVar10,puVar9,(ulonglong)plVar11);
    }
    else {
      plVar11 = (longlong *)(ulonglong)uVar4;
      puVar10 = puVar6;
      FUN_140005af0((longlong *)puVar6,puVar9,uVar4);
    }
    uVar14 = uVar4;
  }
LAB_1400c80fc:
  uVar8 = puVar6[5];
  if (uVar14 == *(uint *)((longlong)puVar6 + 0x24)) {
    if (uVar8 == 0) goto LAB_1400c8184;
LAB_1400c811a:
    uVar12 = puVar6[4];
    uVar7 = FUN_1400020d0(puVar10,puVar9,plVar11,param_4);
    if (((int)uVar7 == 0) && (uVar8 = FUN_140002de0(uVar8,(longlong)(int)uVar12 << 2), uVar8 != 0))
    {
LAB_1400c813b:
      if (0 < (longlong)(int)puVar6[4]) {
        *(uint *)((uVar8 - 4) + (longlong)(int)puVar6[4] * 4) = uVar14;
      }
      puVar6[5] = uVar8;
      goto LAB_1400c8184;
    }
  }
  else {
    if (uVar8 != 0) goto LAB_1400c811a;
    uVar8 = puVar6[4];
    uVar7 = FUN_1400020d0(puVar10,puVar9,plVar11,param_4);
    if (((int)uVar7 == 0) && (uVar8 = FUN_140002c10((longlong)(int)uVar8 * 4 + 4), uVar8 != 0)) {
      uVar4 = (uint)puVar6[4];
      if (1 < (int)uVar4) {
        uVar5 = uVar4 - 1;
        uVar2 = *(undefined4 *)((longlong)puVar6 + 0x24);
        if (uVar4 < 9) {
          uVar12 = 0;
        }
        else {
          uVar12 = (ulonglong)(uVar5 & 0x7ffffff8);
          lVar13 = 0;
          do {
            puVar1 = (undefined4 *)(uVar8 + lVar13);
            *puVar1 = uVar2;
            puVar1[1] = uVar2;
            puVar1[2] = uVar2;
            puVar1[3] = uVar2;
            puVar1 = (undefined4 *)(uVar8 + 0x10 + lVar13);
            *puVar1 = uVar2;
            puVar1[1] = uVar2;
            puVar1[2] = uVar2;
            puVar1[3] = uVar2;
            lVar13 = lVar13 + 0x20;
          } while ((ulonglong)(uVar5 >> 3 & 0xfffffff) * 0x20 != lVar13);
          if ((uVar5 & 0x7ffffff8) == uVar5) goto LAB_1400c813b;
        }
        do {
          *(undefined4 *)(uVar8 + uVar12 * 4) = uVar2;
          uVar12 = uVar12 + 1;
        } while (uVar5 != uVar12);
      }
      goto LAB_1400c813b;
    }
  }
  *(undefined1 *)((longlong)puVar6 + 0x1c) = 7;
  if (*(int *)((longlong)puVar6 + 0x14) != 0) {
    FUN_140005c40((longlong *)puVar6);
  }
LAB_1400c8184:
  *(int *)(puVar6 + 4) = (int)puVar6[4] + 1;
  puVar10 = (ulonglong *)*param_3;
  if (((~(uint)puVar10[1] & 0x202) == 0) && (*(char *)((longlong)puVar10 + 10) == '\x01')) {
    puVar9 = (undefined8 *)puVar10[2];
  }
  else if (((uint)puVar10[1] & 1) == 0) {
    puVar9 = (undefined8 *)FUN_140033110(puVar10,1);
    puVar10 = (ulonglong *)*param_3;
  }
  else {
    puVar9 = (undefined8 *)0x0;
  }
  uVar8 = puVar10[1];
  if (((uVar8 & 2) == 0) || (*(char *)((longlong)puVar10 + 10) != '\x01')) {
    if ((uVar8 & 0x10) == 0) {
      iVar3 = 0;
      if ((uVar8 & 1) == 0) {
        iVar3 = FUN_1400330e0(puVar10,1);
      }
    }
    else {
      iVar3 = *(int *)((longlong)puVar10 + 0xc);
      if ((uVar8 & 0x4000) != 0) {
        iVar3 = iVar3 + (int)*puVar10;
      }
    }
  }
  else {
    iVar3 = *(int *)((longlong)puVar10 + 0xc);
  }
  if (puVar9 != (undefined8 *)0x0) {
    uVar8 = puVar6[3];
    uVar4 = (uint)uVar8 + iVar3;
    if ((uint)puVar6[2] <= uVar4) {
      FUN_140005af0((longlong *)puVar6,puVar9,iVar3);
      return;
    }
    if (iVar3 != 0) {
      *(uint *)(puVar6 + 3) = uVar4;
      FUN_1400d2d90((undefined8 *)((ulonglong)(uint)uVar8 + puVar6[1]),puVar9,(longlong)iVar3);
      return;
    }
  }
  return;
}

