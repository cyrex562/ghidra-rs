
void FUN_1400c0590(longlong *param_1,int param_2,undefined8 *param_3)

{
  longlong lVar1;
  ulonglong *puVar2;
  int iVar3;
  ulonglong uVar4;
  byte *pbVar5;
  uint uVar6;
  longlong *plVar7;
  byte *pbVar8;
  byte bVar9;
  char *pcVar10;
  uint uVar11;
  uint *puVar12;
  byte bVar13;
  int iVar14;
  uint local_34;
  
  lVar1 = *(longlong *)(*param_1 + 0x28);
  puVar12 = *(uint **)(param_1[1] + 8);
  puVar2 = (ulonglong *)*param_3;
  uVar4 = puVar2[1];
  if (((uVar4 & 2) == 0) || (*(char *)((longlong)puVar2 + 10) != '\x01')) {
    if ((uVar4 & 0x10) == 0) {
      iVar3 = 0;
      if ((uVar4 & 1) == 0) {
        iVar3 = FUN_1400330e0(puVar2,1);
      }
    }
    else {
      iVar3 = *(int *)((longlong)puVar2 + 0xc);
      if ((uVar4 & 0x4000) != 0) {
        iVar3 = iVar3 + (int)*puVar2;
      }
    }
  }
  else {
    iVar3 = *(int *)((longlong)puVar2 + 0xc);
  }
  if (*(int *)(lVar1 + 0xa8) < iVar3) {
    *(undefined4 *)((longlong)param_1 + 0x24) = 1;
    plVar7 = (longlong *)*param_1;
    pcVar10 = "LIKE or GLOB pattern too complex";
    goto LAB_1400c061f;
  }
  if (param_2 == 3) {
    puVar2 = (ulonglong *)param_3[2];
    if (puVar2 == (ulonglong *)0x0) {
      return;
    }
    if (((~(uint)puVar2[1] & 0x202) == 0) && (*(char *)((longlong)puVar2 + 10) == '\x01')) {
      pbVar5 = (byte *)puVar2[2];
    }
    else {
      if (((uint)puVar2[1] & 1) != 0) {
        return;
      }
      pbVar5 = (byte *)FUN_140033110(puVar2,1);
    }
    if (pbVar5 == (byte *)0x0) {
      return;
    }
    bVar9 = *pbVar5;
    uVar11 = (uint)bVar9;
    if (pbVar5 != (byte *)0xffffffffffffffff && bVar9 != 0) {
      pbVar8 = pbVar5;
      bVar13 = bVar9;
      iVar3 = 0;
      do {
        iVar14 = iVar3;
        if (bVar13 < 0xc0) {
          pbVar8 = pbVar8 + 1;
          bVar13 = *pbVar8;
        }
        else {
          do {
            bVar13 = pbVar8[1];
            pbVar8 = pbVar8 + 1;
          } while ((char)bVar13 < -0x40);
        }
      } while ((bVar13 != 0) && (iVar3 = iVar14 + 1, pbVar8 != (byte *)0xffffffffffffffff));
      if (iVar14 == 0) {
        if (0xbf < bVar9) {
          uVar6 = (uint)(byte)"destination database is in use"[(ulonglong)bVar9 + 4];
          bVar9 = pbVar5[1];
          if ((char)bVar9 < -0x40) {
            pbVar5 = pbVar5 + 2;
            do {
              uVar6 = uVar6 << 6 | (uint)(bVar9 & 0x3f);
              bVar9 = *pbVar5;
              pbVar5 = pbVar5 + 1;
            } while ((char)bVar9 < -0x40);
          }
          uVar11 = uVar6;
          if ((uVar6 & 0xfffff800) == 0xd800) {
            uVar11 = 0xfffd;
          }
          if (uVar6 < 0x80) {
            uVar11 = 0xfffd;
          }
          if ((uVar6 & 0xfffffffe) == 0xfffe) {
            uVar11 = 0xfffd;
          }
        }
        if ((uVar11 == (byte)*puVar12) || (uVar11 == *(byte *)((longlong)puVar12 + 1))) {
          local_34 = *puVar12;
          uVar6 = local_34 >> 8;
          if (uVar11 == (local_34 & 0xff)) {
            local_34 = local_34 & 0xffffff00;
          }
          puVar12 = &local_34;
          if (uVar11 == (uVar6 & 0xff)) {
            local_34._0_2_ = (ushort)(byte)local_34;
          }
        }
        goto LAB_1400c0674;
      }
    }
    *(undefined4 *)((longlong)param_1 + 0x24) = 1;
    plVar7 = (longlong *)*param_1;
    pcVar10 = "ESCAPE expression must be a single character";
LAB_1400c061f:
    FUN_14000d980(plVar7,(undefined8 *)pcVar10,-1,'\x01',(undefined *)0xffffffffffffffff);
    return;
  }
  uVar11 = (uint)*(byte *)((longlong)puVar12 + 2);
LAB_1400c0674:
  puVar2 = (ulonglong *)*param_3;
  if (puVar2 != (ulonglong *)0x0) {
    if (((~(uint)puVar2[1] & 0x202) == 0) && (*(char *)((longlong)puVar2 + 10) == '\x01')) {
      pbVar5 = (byte *)puVar2[2];
      goto LAB_1400c06b0;
    }
    if (((uint)puVar2[1] & 1) == 0) {
      pbVar5 = (byte *)FUN_140033110(puVar2,1);
      goto LAB_1400c06b0;
    }
  }
  pbVar5 = (byte *)0x0;
LAB_1400c06b0:
  puVar2 = (ulonglong *)param_3[1];
  if (puVar2 == (ulonglong *)0x0) {
    return;
  }
  if (((~(uint)puVar2[1] & 0x202) == 0) && (*(char *)((longlong)puVar2 + 10) == '\x01')) {
    pbVar8 = (byte *)puVar2[2];
  }
  else {
    if (((uint)puVar2[1] & 1) != 0) {
      return;
    }
    pbVar8 = (byte *)FUN_140033110(puVar2,1);
  }
  if (pbVar5 == (byte *)0x0 || pbVar8 == (byte *)0x0) {
    return;
  }
  uVar4 = FUN_140012aa0(pbVar5,pbVar8,(byte *)puVar12,uVar11);
  uVar4 = (ulonglong)((int)uVar4 == 0);
  puVar2 = (ulonglong *)*param_1;
  if ((*(byte *)((longlong)puVar2 + 9) & 0x24) == 0) {
    *puVar2 = uVar4;
    *(undefined2 *)(puVar2 + 1) = 4;
    return;
  }
  FUN_140034420((longlong *)puVar2,uVar4);
  return;
}

