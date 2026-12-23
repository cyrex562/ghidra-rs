
uint FUN_140009f90(longlong *param_1,double *param_2,longlong *param_3,longlong *param_4,
                  double *param_5,uint param_6)

{
  byte bVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  longlong *plVar5;
  double *pdVar6;
  undefined8 *puVar7;
  double *pdVar8;
  longlong *plVar9;
  longlong *plVar10;
  longlong lVar11;
  ulonglong uVar12;
  double *local_48;
  
  plVar9 = param_3;
  plVar10 = param_4;
  if ((param_2 == (double *)0x0) && (param_2 = *(double **)param_1[4], param_2 == (double *)0x0)) {
    uVar12 = 0xffffffff;
    param_2 = (double *)0x0;
  }
  else {
    uVar12 = (ulonglong)((int)param_1[5] - 1);
    if (0 < (int)param_1[5]) {
      plVar5 = (longlong *)(uVar12 * 0x20 + param_1[4]);
      plVar9 = (longlong *)&DAT_1400fd2b0;
      do {
        if (*plVar5 != 0) {
          lVar11 = 0;
          do {
            bVar1 = *(byte *)(*plVar5 + lVar11);
            if (bVar1 == *(byte *)((longlong)param_2 + lVar11)) {
              if ((ulonglong)bVar1 == 0) goto LAB_14000a095;
            }
            else if ((&DAT_1400fd2b0)[bVar1] !=
                     (&DAT_1400fd2b0)[*(byte *)((longlong)param_2 + lVar11)]) break;
            lVar11 = lVar11 + 1;
          } while( true );
        }
        iVar4 = (int)uVar12;
        if (iVar4 == 0) {
          lVar11 = 0;
          do {
            bVar1 = (&DAT_1400ff83a)[lVar11];
            if (bVar1 == *(byte *)((longlong)param_2 + lVar11)) {
              if ((ulonglong)bVar1 == 0) {
                uVar12 = 0;
                pdVar8 = param_2;
                goto LAB_14000a0b2;
              }
            }
            else if ((&DAT_1400fd2b0)[bVar1] !=
                     (&DAT_1400fd2b0)[*(byte *)((longlong)param_2 + lVar11)]) break;
            lVar11 = lVar11 + 1;
          } while( true );
        }
        plVar5 = plVar5 + -4;
        uVar12 = (ulonglong)(iVar4 - 1);
      } while (0 < iVar4);
      uVar12 = 0xffffffff;
    }
  }
LAB_14000a095:
  pdVar8 = param_2;
  if ((int)uVar12 < 2 && (int)uVar12 != 0) {
    uVar2 = 1;
    local_48 = (double *)0x0;
  }
  else {
LAB_14000a0b2:
    param_2 = pdVar8;
    pdVar6 = (double *)
             FUN_140005e30((undefined1 (*) [16])"ATTACH x AS %Q",(double)pdVar8,plVar9,
                           (longlong)param_4);
    if (pdVar6 == (double *)0x0) {
      uVar2 = 7;
      local_48 = (double *)0x0;
    }
    else {
      plVar9 = (longlong *)0xffffffff;
      plVar10 = (longlong *)0x80;
      param_2 = pdVar6;
      uVar2 = FUN_140013f30(param_1,(longlong *)pdVar6,0xffffffff,0x80,0,&local_48,(longlong *)0x0);
      if (DAT_14011ca28 != 0) {
        iVar4 = (*DAT_14011ca60)(pdVar6);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(pdVar6);
      if (uVar2 == 0) {
        *(char *)((longlong)param_1 + 0xc4) = (char)uVar12;
        *(byte *)(param_1 + 0x19) = *(byte *)(param_1 + 0x19) | 4;
        uVar3 = FUN_140008ab0(local_48,param_2,(double)plVar9,plVar10);
        *(byte *)(param_1 + 0x19) = *(byte *)(param_1 + 0x19) & 0xfb;
        uVar2 = 1;
        if (uVar3 == 0x65) {
          puVar7 = FUN_140008940((longlong)param_1,(longlong)pdVar8);
          param_2 = pdVar8;
          if (puVar7 != (undefined8 *)0x0) {
            puVar7 = (undefined8 *)puVar7[1];
            puVar7[3] = param_3;
            *puVar7 = param_4;
            puVar7[1] = param_5;
            param_2 = DAT_14011cbb0;
            if ((longlong)DAT_14011cbb0 < (longlong)param_5) {
              param_2 = param_5;
            }
            puVar7[2] = param_2;
            *(uint *)((longlong)puVar7 + 0x2c) = param_6;
            uVar2 = 0;
            param_3 = (longlong *)0x0;
          }
        }
      }
    }
  }
  FUN_140009ec0((longlong *)local_48,(longlong *)param_2,(double)plVar9,plVar10);
  if (((param_6 & 1) != 0) && (param_3 != (longlong *)0x0)) {
    if (DAT_14011ca28 != 0) {
      iVar4 = (*DAT_14011ca60)(param_3);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(param_3);
  }
  return uVar2;
}

