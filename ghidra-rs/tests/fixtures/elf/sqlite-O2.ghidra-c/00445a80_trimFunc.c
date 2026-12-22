
void trimFunc(long param_1,int param_2,long *param_3)

{
  byte *pbVar1;
  byte bVar2;
  ushort uVar3;
  long lVar4;
  ulong uVar5;
  uint uVar6;
  int iVar7;
  void *__s1;
  byte *pbVar8;
  byte *pbVar9;
  uint uVar10;
  undefined **ppuVar11;
  byte bVar12;
  ulong uVar13;
  int iVar14;
  undefined **ppuVar15;
  uint uVar16;
  undefined **local_68;
  undefined **local_60;
  byte *local_50;
  uint local_44;
  long local_40;
  
  lVar4 = *param_3;
  uVar3 = *(ushort *)(lVar4 + 8);
  if (aType_70[uVar3 & 0x3f] == '\x05') {
    return;
  }
  if (((~(uint)uVar3 & 0x202) == 0) && (*(char *)(lVar4 + 10) == '\x01')) {
    __s1 = *(void **)(lVar4 + 0x10);
  }
  else {
    if ((uVar3 & 1) != 0) {
      return;
    }
    __s1 = (void *)valueToText(lVar4,1);
  }
  if (__s1 == (void *)0x0) {
    return;
  }
  uVar6 = sqlite3ValueBytes(*param_3,1);
  if (param_2 == 1) {
    uVar5 = *(ulong *)(*(long *)(param_1 + 8) + 8);
    local_44 = (uint)uVar5;
    uVar13 = (ulong)(local_44 & 1);
    if ((uVar5 & 1) == 0) {
      if (((uVar5 & 2) != 0) && (uVar6 != 0)) {
        local_40 = 1;
        local_50 = (byte *)0x0;
        local_60 = (undefined **)&lenOne_5;
        local_68 = &azOne_4;
LAB_00445d86:
LAB_00445da0:
        ppuVar11 = local_68;
        ppuVar15 = local_60;
        do {
          uVar10 = *(uint *)ppuVar15;
          if (uVar10 <= uVar6) {
            uVar16 = uVar6 - uVar10;
            iVar7 = memcmp((void *)((ulong)uVar16 + (long)__s1),*ppuVar11,(ulong)uVar10);
            if (iVar7 == 0) goto LAB_00445e80;
          }
          ppuVar15 = (undefined **)((long)ppuVar15 + 4);
          ppuVar11 = ppuVar11 + 1;
          if ((undefined **)((long)local_60 + local_40 * 4) == ppuVar15) {
            uVar16 = uVar6;
            goto LAB_00445dea;
          }
        } while( true );
      }
    }
    else if (uVar6 != 0) {
      local_50 = (byte *)0x0;
      local_60 = (undefined **)&lenOne_5;
      local_68 = &azOne_4;
LAB_00445d09:
      local_40 = (long)(int)uVar13;
LAB_00445d30:
      ppuVar11 = local_68;
      ppuVar15 = local_60;
      do {
        uVar10 = *(uint *)ppuVar15;
        if (uVar10 <= uVar6) {
          iVar7 = memcmp(__s1,*ppuVar11,(ulong)uVar10);
          if (iVar7 == 0) goto LAB_00445e48;
        }
        ppuVar15 = (undefined **)((long)ppuVar15 + 4);
        ppuVar11 = ppuVar11 + 1;
        if ((undefined **)((long)local_60 + local_40 * 4) == ppuVar15) {
          if ((local_44 & 2) != 0) goto LAB_00445d86;
          goto LAB_00445e70;
        }
      } while( true );
    }
    goto LAB_00445e04;
  }
  lVar4 = param_3[1];
  if (lVar4 == 0) {
    return;
  }
  if (((~*(ushort *)(lVar4 + 8) & 0x202) == 0) && (*(char *)(lVar4 + 10) == '\x01')) {
    local_50 = *(byte **)(lVar4 + 0x10);
  }
  else {
    if ((*(ushort *)(lVar4 + 8) & 1) != 0) {
      return;
    }
    local_50 = (byte *)valueToText(lVar4,1);
  }
  if (local_50 == (byte *)0x0) {
    return;
  }
  if (*local_50 == 0) goto LAB_00445e04;
  pbVar8 = local_50;
  bVar12 = *local_50;
  iVar7 = 0;
  do {
    while( true ) {
      iVar14 = iVar7;
      pbVar9 = pbVar8 + 1;
      bVar2 = pbVar8[1];
      if ((bVar12 < 0xc0) || ((bVar2 & 0xc0) != 0x80)) break;
      do {
        bVar12 = pbVar9[1];
        pbVar9 = pbVar9 + 1;
      } while ((bVar12 & 0xc0) == 0x80);
      pbVar8 = pbVar9;
      iVar7 = iVar14 + 1;
      if (bVar12 == 0) goto LAB_00445bdb;
    }
    pbVar8 = pbVar9;
    bVar12 = bVar2;
    iVar7 = iVar14 + 1;
  } while (bVar2 != 0);
LAB_00445bdb:
  local_68 = (undefined **)contextMalloc(param_1,(long)(iVar14 + 1) * 0xc);
  if (local_68 == (undefined **)0x0) {
    return;
  }
  if (*local_50 == 0) goto LAB_00445e04;
  local_60 = local_68 + (iVar14 + 1);
  uVar13 = 1;
  pbVar8 = local_50;
  while( true ) {
    local_68[uVar13 - 1] = pbVar8;
    pbVar9 = pbVar8 + 1;
    if ((*pbVar8 < 0xc0) || ((pbVar8[1] & 0xc0) != 0x80)) {
      uVar10 = 1;
    }
    else {
      do {
        pbVar1 = pbVar9 + 1;
        pbVar9 = pbVar9 + 1;
      } while ((*pbVar1 & 0xc0) == 0x80);
      uVar10 = (int)pbVar9 - (int)pbVar8;
    }
    *(uint *)((long)local_60 + (uVar13 - 1) * 4) = uVar10;
    if (*pbVar9 == 0) break;
    uVar13 = uVar13 + 1;
    pbVar8 = pbVar9;
  }
  uVar5 = *(ulong *)(*(long *)(param_1 + 8) + 8);
  local_44 = (uint)uVar5;
  if ((uVar5 & 1) == 0) {
    if (((uVar5 & 2) != 0) && (uVar6 != 0)) {
      local_40 = (long)(int)uVar13;
      goto LAB_00445d86;
    }
  }
  else if (uVar6 != 0) goto LAB_00445d09;
  goto LAB_00445df2;
LAB_00445e48:
  uVar16 = 0;
  __s1 = (void *)((long)__s1 + (ulong)uVar10);
  uVar6 = uVar6 - uVar10;
  if (uVar6 == 0) goto code_r0x00445e5b;
  goto LAB_00445d30;
LAB_00445e80:
  uVar6 = uVar16;
  if (uVar16 == 0) goto LAB_00445e8d;
  goto LAB_00445da0;
LAB_00445e8d:
  uVar16 = 0;
  goto LAB_00445dea;
code_r0x00445e5b:
  if ((local_44 & 2) == 0) {
LAB_00445e70:
    uVar16 = uVar6;
  }
LAB_00445dea:
  uVar6 = uVar16;
  if (local_50 != (byte *)0x0) {
LAB_00445df2:
    sqlite3_free(local_68);
  }
LAB_00445e04:
  setResultStrOrError(param_1,__s1,uVar6,1,0xffffffffffffffff);
  return;
}

