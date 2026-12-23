
void FUN_1400c9e70(longlong *param_1,undefined8 param_2,undefined8 *param_3)

{
  byte bVar1;
  uint uVar2;
  undefined ***pppuVar3;
  double *pdVar4;
  ulonglong *puVar5;
  undefined **ppuVar6;
  undefined *puVar7;
  bool bVar8;
  double dVar9;
  int iVar10;
  int iVar11;
  uint uVar12;
  undefined **ppuVar13;
  undefined **ppuVar14;
  ulonglong uVar15;
  uint uVar16;
  undefined **ppuVar17;
  longlong *plVar18;
  undefined ***pppuVar19;
  ulonglong *puVar20;
  longlong lVar21;
  bool bVar22;
  undefined *local_220 [3];
  int local_208;
  int local_1f0;
  longlong local_e8;
  longlong local_d8;
  undefined **local_90;
  undefined8 local_88;
  undefined8 uStack_80;
  undefined8 local_78;
  undefined8 uStack_70;
  undefined8 local_68;
  undefined8 uStack_60;
  undefined **local_58;
  undefined **local_50;
  longlong *local_48;
  
  pppuVar3 = *(undefined ****)(*param_1 + 0x28);
  puVar20 = (ulonglong *)*param_3;
  if (puVar20 == (ulonglong *)0x0) {
LAB_1400c9ecb:
    ppuVar13 = (undefined **)0x0;
  }
  else if (((~(uint)puVar20[1] & 0x202) == 0) && (*(char *)((longlong)puVar20 + 10) == '\x01')) {
    ppuVar13 = (undefined **)puVar20[2];
  }
  else {
    if (((uint)puVar20[1] & 1) != 0) goto LAB_1400c9ecb;
    ppuVar13 = (undefined **)FUN_140033110(puVar20,1);
  }
  puVar20 = (ulonglong *)param_3[1];
  if (puVar20 == (ulonglong *)0x0) {
LAB_1400c9f01:
    puVar20 = (ulonglong *)0x0;
  }
  else if (((~(uint)puVar20[1] & 0x202) == 0) && (*(char *)((longlong)puVar20 + 10) == '\x01')) {
    puVar20 = (ulonglong *)puVar20[2];
  }
  else {
    if (((uint)puVar20[1] & 1) != 0) goto LAB_1400c9f01;
    puVar20 = (ulonglong *)FUN_140033110(puVar20,1);
  }
  pdVar4 = (double *)param_3[4];
  dVar9 = pdVar4[1];
  if (((ulonglong)dVar9 & 0x24) == 0) {
    if (((ulonglong)dVar9 & 8) == 0) {
      if ((((ulonglong)dVar9 & 0x12) == 0) || (pdVar4[2] == 0.0)) {
        iVar11 = 0;
      }
      else {
        lVar21 = FUN_140034180((longlong)pdVar4);
        iVar11 = (int)lVar21;
      }
    }
    else {
      lVar21 = FUN_140034140(*pdVar4);
      iVar11 = (int)lVar21;
    }
  }
  else {
    iVar11 = SUB84(*pdVar4,0);
  }
  local_50 = pppuVar3[6];
  puVar5 = (ulonglong *)param_3[5];
  if (puVar5 == (ulonglong *)0x0) {
LAB_1400c9f7b:
    ppuVar14 = (undefined **)0x0;
  }
  else if (((~(uint)puVar5[1] & 0x202) == 0) && (*(char *)((longlong)puVar5 + 10) == '\x01')) {
    ppuVar14 = (undefined **)puVar5[2];
  }
  else {
    if (((uint)puVar5[1] & 1) != 0) goto LAB_1400c9f7b;
    ppuVar14 = (undefined **)FUN_140033110(puVar5,1);
  }
  pdVar4 = (double *)param_3[6];
  dVar9 = pdVar4[1];
  if (((ulonglong)dVar9 & 0x24) == 0) {
    if (((ulonglong)dVar9 & 8) == 0) {
      if ((((ulonglong)dVar9 & 0x12) == 0) || (pdVar4[2] == 0.0)) {
        iVar10 = 0;
      }
      else {
        lVar21 = FUN_140034180((longlong)pdVar4);
        iVar10 = (int)lVar21;
      }
    }
    else {
      lVar21 = FUN_140034140(*pdVar4);
      iVar10 = (int)lVar21;
    }
  }
  else {
    iVar10 = *(int *)pdVar4;
  }
  local_58 = pppuVar3[0x3f];
  pppuVar3[0x3f] = (undefined **)0x0;
  if ((ppuVar13 == (undefined **)0x0) || (puVar20 == (ulonglong *)0x0)) goto LAB_1400ca22a;
  ppuVar6 = pppuVar3[6];
  if (iVar10 != 0) {
    pppuVar3[6] = (undefined **)((ulonglong)ppuVar6 & 0xffffffff9fffffff);
  }
  ppuVar17 = ppuVar13;
  pppuVar19 = pppuVar3;
  local_48 = param_1;
  iVar11 = FUN_1400caa60(local_220,(longlong)ppuVar13,(undefined *)pppuVar3,(byte *)puVar20,iVar11);
  plVar18 = local_48;
  pppuVar3[6] = (undefined **)((ulonglong)pppuVar3[6] | (ulonglong)((uint)ppuVar6 & 0x60000000));
  bVar8 = true;
  if (iVar11 == 0) {
    bVar22 = ((ulonglong)local_50 & 0x4000000) == 0;
    ppuVar17 = (undefined **)CONCAT71((int7)((ulonglong)ppuVar17 >> 8),local_e8 != 0 && bVar22);
    if ((local_e8 != 0 && bVar22) && (*(char *)(local_e8 + 0x3f) == '\x02')) {
      local_68 = 0;
      uStack_60 = 0;
      local_78 = 0;
      uStack_70 = 0;
      local_88 = 0;
      uStack_80 = 0;
      ppuVar17 = *(undefined ***)(local_e8 + 0x40);
      pppuVar19 = &local_90;
      local_90 = local_220;
      FUN_140086490((longlong *)local_220,(longlong)ppuVar17,pppuVar19);
      bVar8 = local_208 != 0 && local_1f0 != 0;
      goto LAB_1400ca02a;
    }
    if (local_d8 != 0) {
      if ((((ulonglong)local_50 & 0x4000000) == 0) &&
         (uVar15 = FUN_1400cad40((ulonglong *)local_220), (int)uVar15 != 0)) goto LAB_1400ca02a;
      if (*(undefined **)(local_d8 + 0x30) == (undefined *)0x0) {
        uVar12 = 0xffff8000;
      }
      else {
        ppuVar14 = pppuVar3[4] + 3;
        uVar12 = 0xffffffff;
        do {
          uVar12 = uVar12 + 1;
          puVar7 = *ppuVar14;
          ppuVar14 = ppuVar14 + 4;
        } while (puVar7 != *(undefined **)(local_d8 + 0x30));
      }
      uVar2 = *(uint *)(pppuVar3 + 5);
      ppuVar17 = (undefined **)(ulonglong)uVar2;
      uVar16 = uVar2 - 1;
      if (0 < (int)uVar2) {
        ppuVar17 = pppuVar3[4] + (ulonglong)uVar16 * 4;
        pppuVar19 = (undefined ***)&DAT_1400ff83a;
        puVar20 = (ulonglong *)&DAT_1400fd2b0;
        do {
          if (*ppuVar17 != (undefined *)0x0) {
            lVar21 = 0;
            do {
              bVar1 = (*ppuVar17)[lVar21];
              if (bVar1 == *(byte *)((longlong)ppuVar13 + lVar21)) {
                if ((ulonglong)bVar1 == 0) goto LAB_1400ca1ed;
              }
              else if ((&DAT_1400fd2b0)[bVar1] !=
                       (&DAT_1400fd2b0)[*(byte *)((longlong)ppuVar13 + lVar21)]) break;
              lVar21 = lVar21 + 1;
            } while( true );
          }
          if (uVar16 == 0) {
            lVar21 = 0;
            do {
              bVar1 = (&DAT_1400ff83a)[lVar21];
              if (bVar1 == *(byte *)((longlong)ppuVar13 + lVar21)) {
                if ((ulonglong)bVar1 == 0) {
                  uVar16 = 0;
                  goto LAB_1400ca1ed;
                }
              }
              else if ((&DAT_1400fd2b0)[bVar1] !=
                       (&DAT_1400fd2b0)[*(byte *)((longlong)ppuVar13 + lVar21)]) break;
              lVar21 = lVar21 + 1;
            } while( true );
          }
          ppuVar17 = ppuVar17 + -4;
          bVar8 = 0 < (int)uVar16;
          uVar16 = uVar16 - 1;
        } while (bVar8);
        uVar16 = 0xffffffff;
LAB_1400ca1ed:
        plVar18 = local_48;
      }
      if (uVar12 == uVar16) {
        plVar18 = (longlong *)*plVar18;
        if ((*(byte *)((longlong)plVar18 + 9) & 0x24) == 0) {
          *plVar18 = 1;
          *(undefined2 *)(plVar18 + 1) = 4;
        }
        else {
          ppuVar17 = (undefined **)0x1;
          FUN_140034420(plVar18,1);
        }
      }
    }
  }
  else {
LAB_1400ca02a:
    if ((bVar8) && (ppuVar14 != (undefined **)0x0)) {
      pppuVar19 = (undefined ***)param_3[2];
      puVar20 = (ulonglong *)param_3[3];
      FUN_1400cbb20(plVar18,(char *)ppuVar14,(ulonglong *)pppuVar19,puVar20);
      ppuVar17 = ppuVar14;
    }
  }
  FUN_1400cbc60((longlong *)local_220,ppuVar17,(longlong)pppuVar19,(longlong *)puVar20);
LAB_1400ca22a:
  pppuVar3[0x3f] = local_58;
  return;
}

