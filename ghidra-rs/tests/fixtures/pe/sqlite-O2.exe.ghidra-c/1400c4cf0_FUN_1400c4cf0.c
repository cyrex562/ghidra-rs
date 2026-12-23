
void FUN_1400c4cf0(undefined8 *param_1,int param_2,undefined8 *param_3)

{
  byte *pbVar1;
  ulonglong *puVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  byte *pbVar6;
  byte *pbVar7;
  byte bVar8;
  ulonglong uVar9;
  undefined4 *puVar10;
  undefined8 *puVar11;
  ulonglong uVar12;
  uint uVar13;
  ulonglong uVar14;
  undefined4 *puVar15;
  
  puVar2 = (ulonglong *)*param_3;
  uVar3 = (uint)puVar2[1];
  if ((0xaaaaaaaaaaaaaaaaU >> ((ulonglong)uVar3 & 0x3f) & 1) != 0) {
    return;
  }
  if (((~uVar3 & 0x202) == 0) && (*(char *)((longlong)puVar2 + 10) == '\x01')) {
    puVar11 = (undefined8 *)puVar2[2];
  }
  else {
    if ((uVar3 & 1) != 0) {
      return;
    }
    puVar11 = (undefined8 *)FUN_140033110(puVar2,1);
  }
  if (puVar11 == (undefined8 *)0x0) {
    return;
  }
  puVar2 = (ulonglong *)*param_3;
  uVar9 = puVar2[1];
  if (((uVar9 & 2) == 0) || (*(char *)((longlong)puVar2 + 10) != '\x01')) {
    if ((uVar9 & 0x10) == 0) {
      uVar14 = 0;
      if ((uVar9 & 1) == 0) {
        uVar3 = FUN_1400330e0(puVar2,1);
        uVar14 = (ulonglong)uVar3;
      }
    }
    else {
      uVar14 = (ulonglong)*(uint *)((longlong)puVar2 + 0xc);
      if ((uVar9 & 0x4000) != 0) {
        uVar14 = (ulonglong)(*(uint *)((longlong)puVar2 + 0xc) + (int)*puVar2);
      }
    }
  }
  else {
    uVar14 = (ulonglong)*(uint *)((longlong)puVar2 + 0xc);
  }
  uVar3 = (uint)uVar14;
  if (param_2 == 1) {
    puVar10 = &DAT_14010801c;
    puVar15 = &DAT_140108020;
    uVar9 = 1;
  }
  else {
    puVar2 = (ulonglong *)param_3[1];
    if (puVar2 == (ulonglong *)0x0) {
      return;
    }
    if (((~(uint)puVar2[1] & 0x202) == 0) && (*(char *)((longlong)puVar2 + 10) == '\x01')) {
      pbVar6 = (byte *)puVar2[2];
    }
    else {
      if (((uint)puVar2[1] & 1) != 0) {
        return;
      }
      pbVar6 = (byte *)FUN_140033110(puVar2,1);
    }
    if (pbVar6 == (byte *)0x0) {
      return;
    }
    bVar8 = *pbVar6;
    if (bVar8 == 0) goto LAB_1400c4eec;
    uVar5 = 0;
    pbVar7 = pbVar6;
    do {
      if (bVar8 < 0xc0) {
        pbVar7 = pbVar7 + 1;
        bVar8 = *pbVar7;
      }
      else {
        do {
          bVar8 = pbVar7[1];
          pbVar7 = pbVar7 + 1;
        } while ((char)bVar8 < -0x40);
      }
      uVar5 = uVar5 + 1;
    } while (bVar8 != 0);
    puVar15 = (undefined4 *)FUN_1400c8710(param_1,(ulonglong)uVar5 * 0xc);
    if (puVar15 == (undefined4 *)0x0) {
      return;
    }
    if (*pbVar6 == 0) goto LAB_1400c4eec;
    puVar10 = puVar15 + (ulonglong)uVar5 * 2;
    uVar9 = 0;
    do {
      *(byte **)(puVar15 + uVar9 * 2) = pbVar6;
      if (*pbVar6 < 0xc0) {
        pbVar7 = pbVar6 + 1;
      }
      else {
        pbVar7 = pbVar6;
        do {
          pbVar1 = pbVar7 + 1;
          pbVar7 = pbVar7 + 1;
        } while ((char)*pbVar1 < -0x40);
      }
      puVar10[uVar9] = (int)pbVar7 - (int)pbVar6;
      uVar9 = uVar9 + 1;
      pbVar6 = pbVar7;
    } while (*pbVar7 != 0);
    uVar9 = uVar9 & 0xffffffff;
  }
  uVar5 = *(uint *)(param_1[1] + 8);
  if (((uVar5 & 1) == 0) || (uVar3 == 0)) {
LAB_1400c4e63:
    uVar3 = (uint)uVar14;
    if (((uVar5 & 2) != 0) && (uVar3 != 0)) {
LAB_1400c4e6c:
      uVar3 = (uint)uVar14;
      uVar12 = 0;
      do {
        uVar5 = puVar10[uVar12];
        if (uVar5 <= uVar3) {
          uVar13 = uVar3 - uVar5;
          uVar14 = (ulonglong)uVar13;
          iVar4 = FUN_1400d1db0((longlong)puVar11 + uVar14,*(longlong *)(puVar15 + uVar12 * 2),
                                (ulonglong)uVar5);
          if (iVar4 == 0) goto code_r0x0001400c4ea9;
        }
        uVar12 = uVar12 + 1;
        if (uVar9 == uVar12) break;
      } while( true );
    }
  }
  else {
    do {
      uVar12 = 0;
      while( true ) {
        uVar13 = puVar10[uVar12];
        if ((uVar13 <= (uint)uVar14) &&
           (iVar4 = FUN_1400d1db0((longlong)puVar11,*(longlong *)(puVar15 + uVar12 * 2),
                                  (ulonglong)uVar13), iVar4 == 0)) break;
        uVar12 = uVar12 + 1;
        if (uVar9 == uVar12) goto LAB_1400c4e63;
      }
      puVar11 = (undefined8 *)((longlong)puVar11 + (ulonglong)uVar13);
      uVar3 = 0;
      uVar13 = (uint)uVar14 - uVar13;
      uVar14 = (ulonglong)uVar13;
    } while (uVar13 != 0);
  }
LAB_1400c4eba:
  if (param_2 != 1) {
    if (DAT_14011ca28 != 0) {
      iVar4 = (*DAT_14011ca60)(puVar15);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(puVar15);
  }
LAB_1400c4eec:
  FUN_14000d700(param_1,puVar11,uVar3,'\x01',(undefined *)0xffffffffffffffff);
  return;
code_r0x0001400c4ea9:
  uVar3 = 0;
  if (uVar13 == 0) goto LAB_1400c4eba;
  goto LAB_1400c4e6c;
}

