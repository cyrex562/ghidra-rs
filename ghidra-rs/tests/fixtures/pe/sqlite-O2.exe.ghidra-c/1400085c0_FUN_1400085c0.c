
undefined1 (*) [16]
FUN_1400085c0(longlong *param_1,longlong *param_2,ulonglong *param_3,undefined *param_4)

{
  byte bVar1;
  ulonglong *puVar2;
  ulonglong uVar3;
  uint uVar4;
  int iVar5;
  int iVar6;
  undefined8 *puVar7;
  undefined8 uVar8;
  undefined1 (*pauVar9) [16];
  double *pdVar10;
  longlong lVar11;
  longlong *plVar12;
  double *pdVar13;
  ulonglong *puVar14;
  longlong *plVar15;
  undefined *puVar16;
  longlong *plVar17;
  longlong lVar18;
  ulonglong uVar19;
  double *local_58;
  undefined8 *local_50;
  undefined1 (*local_48) [16];
  
  puVar14 = param_3;
  puVar16 = param_4;
  if (param_2 == (longlong *)0x0) {
    param_2 = *(longlong **)param_1[4];
    plVar12 = param_2;
    puVar7 = FUN_140008940((longlong)param_1,(longlong)param_2);
    if (param_2 != (longlong *)0x0) goto LAB_14000860b;
    uVar19 = 0xffffffff;
    param_2 = (longlong *)0x0;
  }
  else {
    puVar7 = FUN_140008940((longlong)param_1,(longlong)param_2);
LAB_14000860b:
    uVar4 = *(uint *)(param_1 + 5);
    plVar12 = (longlong *)(ulonglong)uVar4;
    uVar19 = (ulonglong)(uVar4 - 1);
    if (0 < (int)uVar4) {
      plVar12 = (longlong *)((ulonglong)(uVar4 - 1) * 0x20 + param_1[4]);
      puVar14 = (ulonglong *)&DAT_1400ff83a;
      puVar16 = &DAT_1400fd2b0;
      do {
        if (*plVar12 != 0) {
          lVar18 = 0;
          do {
            bVar1 = *(byte *)(*plVar12 + lVar18);
            if (bVar1 == *(byte *)((longlong)param_2 + lVar18)) {
              if ((ulonglong)bVar1 == 0) goto joined_r0x0001400087ff;
            }
            else if ((&DAT_1400fd2b0)[bVar1] !=
                     (&DAT_1400fd2b0)[*(byte *)((longlong)param_2 + lVar18)]) break;
            lVar18 = lVar18 + 1;
          } while( true );
        }
        iVar5 = (int)uVar19;
        if (iVar5 == 0) {
          lVar18 = 0;
          do {
            bVar1 = (&DAT_1400ff83a)[lVar18];
            if (bVar1 == *(byte *)((longlong)param_2 + lVar18)) {
              if ((ulonglong)bVar1 == 0) {
                uVar19 = 0;
                goto joined_r0x0001400087ff;
              }
            }
            else if ((&DAT_1400fd2b0)[bVar1] !=
                     (&DAT_1400fd2b0)[*(byte *)((longlong)param_2 + lVar18)]) break;
            lVar18 = lVar18 + 1;
          } while( true );
        }
        plVar12 = plVar12 + -4;
        uVar19 = (ulonglong)(iVar5 - 1);
      } while (0 < iVar5);
      uVar19 = 0xffffffff;
    }
  }
joined_r0x0001400087ff:
  if (param_3 != (ulonglong *)0x0) {
    *param_3 = 0xffffffffffffffff;
  }
  if ((int)uVar19 < 0) {
    return (undefined1 (*) [16])0x0;
  }
  if (puVar7 != (undefined8 *)0x0) {
    puVar2 = (ulonglong *)puVar7[1];
    if (param_3 != (ulonglong *)0x0) {
      *param_3 = *puVar2;
    }
    if (((ulonglong)param_4 & 1) != 0) {
      return (undefined1 (*) [16])puVar2[3];
    }
    uVar3 = *puVar2;
    uVar8 = FUN_1400020d0(uVar19,plVar12,(longlong *)puVar14,(longlong)puVar16);
    if ((int)uVar8 != 0) {
      return (undefined1 (*) [16])0x0;
    }
    puVar7 = (undefined8 *)FUN_140002c10(uVar3);
    if (puVar7 == (undefined8 *)0x0) {
      return (undefined1 (*) [16])0x0;
    }
    pauVar9 = (undefined1 (*) [16])FUN_1400d2d90(puVar7,(undefined8 *)puVar2[3],*puVar2);
    return pauVar9;
  }
  lVar18 = *(longlong *)(param_1[4] + 8 + uVar19 * 0x20);
  if (lVar18 == 0) {
    return (undefined1 (*) [16])0x0;
  }
  plVar12 = (longlong *)(longlong)*(int *)(*(longlong *)(lVar18 + 8) + 0x34);
  pdVar10 = (double *)
            FUN_140005e30((undefined1 (*) [16])"PRAGMA \"%w\".page_count",(double)param_2,
                          (longlong *)puVar14,(longlong)puVar16);
  if (pdVar10 == (double *)0x0) {
    return (undefined1 (*) [16])0x0;
  }
  plVar15 = (longlong *)0xffffffff;
  plVar17 = (longlong *)0x80;
  pdVar13 = pdVar10;
  uVar4 = FUN_140013f30(param_1,(longlong *)pdVar10,0xffffffff,0x80,0,&local_58,(longlong *)0x0);
  if (DAT_14011ca28 != 0) {
    iVar5 = (*DAT_14011ca60)(pdVar10);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(pdVar10);
  if (uVar4 != 0) {
    return (undefined1 (*) [16])0x0;
  }
  uVar4 = FUN_140008ab0(local_58,pdVar13,(double)plVar15,plVar17);
  if (uVar4 == 100) {
    pdVar13 = (double *)0x0;
    pdVar10 = local_58;
    lVar11 = FUN_140009d20();
    if (param_3 != (ulonglong *)0x0) {
      *param_3 = lVar11 * (longlong)plVar12;
    }
    if (((((ulonglong)param_4 & 1) == 0) &&
        (uVar8 = FUN_1400020d0(pdVar10,pdVar13,plVar15,(longlong)plVar17), (int)uVar8 == 0)) &&
       (local_48 = (undefined1 (*) [16])FUN_140002c10(lVar11 * (longlong)plVar12),
       local_48 != (undefined1 (*) [16])0x0)) {
      pdVar13 = (double *)0x0;
      iVar5 = FUN_140009df0(local_58);
      if (0 < iVar5) {
        lVar18 = **(longlong **)(lVar18 + 8);
        uVar19 = 1;
        pauVar9 = local_48;
        do {
          local_50 = (undefined8 *)0x0;
          plVar17 = (longlong *)0x0;
          iVar6 = (**(code **)(lVar18 + 0x108))(lVar18,uVar19 & 0xffffffff,&local_50);
          puVar7 = local_50;
          plVar15 = plVar12;
          if (iVar6 == 0) {
            pdVar13 = (double *)local_50[1];
            FUN_1400d2d90((undefined8 *)pauVar9,pdVar13,(ulonglong)plVar12);
LAB_1400088f0:
            if ((*(byte *)((longlong)puVar7 + 0x34) & 0x20) == 0) {
              FUN_1400208a0(puVar7);
            }
            else {
              lVar11 = puVar7[5];
              *(int *)(lVar11 + 0x98) = *(int *)(lVar11 + 0x98) + -1;
              puVar7[4] = *(undefined8 *)(lVar11 + 0xa8);
              *(undefined8 **)(lVar11 + 0xa8) = puVar7;
              pdVar13 = (double *)
                        ((ulonglong)(*(int *)(puVar7 + 6) - 1) * *(longlong *)(lVar11 + 0xc0));
              plVar15 = (longlong *)puVar7[1];
              (**(code **)(**(longlong **)(lVar11 + 0x48) + 0x90))();
            }
          }
          else {
            pdVar13 = (double *)0x0;
            FUN_1400d1de0(pauVar9,0,(ulonglong)plVar12);
            puVar7 = local_50;
            if (local_50 != (undefined8 *)0x0) goto LAB_1400088f0;
          }
          uVar19 = uVar19 + 1;
          pauVar9 = (undefined1 (*) [16])(*pauVar9 + (longlong)plVar12);
        } while (iVar5 + 1 != uVar19);
      }
      goto LAB_14000884b;
    }
  }
  local_48 = (undefined1 (*) [16])0x0;
LAB_14000884b:
  FUN_140009ec0((longlong *)local_58,(longlong *)pdVar13,(double)plVar15,plVar17);
  return local_48;
}

