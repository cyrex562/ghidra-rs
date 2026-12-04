
undefined1 (*) [16]
FUN_140051800(undefined1 (*param_1) [16],char *param_2,longlong param_3,uint param_4,int param_5,
             ulonglong param_6)

{
  uint uVar1;
  uint uVar2;
  lconv *plVar3;
  longlong lVar4;
  undefined1 (*pauVar5) [16];
  char cVar6;
  uint uVar7;
  undefined1 (*pauVar8) [16];
  char *pcVar9;
  undefined1 (*pauVar10) [16];
  int iVar11;
  char *pcVar12;
  longlong lVar13;
  
  plVar3 = localeconv();
  pcVar12 = plVar3->decimal_point;
  lVar4 = FUN_14000f200((longlong)pcVar12);
  lVar13 = param_3 - (longlong)param_2;
  if (lVar4 + lVar13 + 6U <= param_6) {
    pauVar10 = param_1;
    if (param_5 != 0) {
      pauVar10 = (undefined1 (*) [16])(*param_1 + 1);
      (*param_1)[0] = 0x2d;
    }
    pauVar5 = (undefined1 (*) [16])(param_1[-1] + param_6 + 0xf);
    if (((int)param_4 < -3) || (lVar4 = (longlong)(int)param_4, lVar13 + 5 < lVar4)) {
      (*pauVar10)[0] = *param_2;
      pcVar9 = *pauVar10 + 1;
      if (param_2[1] != '\0') {
        cVar6 = *pcVar12;
        *pcVar9 = cVar6;
        while (cVar6 != '\0') {
          pcVar12 = pcVar12 + 1;
          cVar6 = *pcVar12;
          pcVar9[1] = cVar6;
          pcVar9 = pcVar9 + 1;
        }
        cVar6 = param_2[1];
        *pcVar9 = cVar6;
        if (cVar6 != '\0') {
          pcVar12 = param_2 + 2;
          do {
            cVar6 = *pcVar12;
            pcVar9[1] = cVar6;
            pcVar9 = pcVar9 + 1;
            pcVar12 = pcVar12 + 1;
          } while (cVar6 != '\0');
        }
      }
      *pcVar9 = 'e';
      iVar11 = 1;
      uVar2 = 1 - param_4;
      if (1 < (int)param_4) {
        uVar2 = param_4 - 1;
      }
      pcVar9[1] = ((int)param_4 < 1) * '\x02' + '+';
      uVar1 = 10;
      do {
        uVar7 = uVar1;
        iVar11 = iVar11 + 1;
        uVar1 = uVar7 * 10;
      } while (uVar7 * 10 <= uVar2);
      pauVar10 = (undefined1 (*) [16])(pcVar9 + 2);
      while (pauVar10 < pauVar5) {
        (*pauVar10)[0] = (char)((int)uVar2 / (int)uVar7) + '0';
        pauVar10 = (undefined1 (*) [16])(*pauVar10 + 1);
        if (iVar11 < 2) goto LAB_140051a7a;
        iVar11 = iVar11 + -1;
        uVar2 = ((int)uVar2 % (int)uVar7) * 10;
      }
    }
    else if ((int)param_4 < 1) {
      cVar6 = *pcVar12;
      (*pauVar10)[0] = cVar6;
      while (cVar6 != '\0') {
        pcVar12 = pcVar12 + 1;
        cVar6 = *pcVar12;
        (*pauVar10)[1] = cVar6;
        pauVar10 = (undefined1 (*) [16])(*pauVar10 + 1);
      }
      pauVar8 = (undefined1 (*) [16])((longlong)pauVar10 + (lVar13 - lVar4));
      if (pauVar8 <= pauVar5) {
        if ((int)param_4 < 0) {
          FUN_14000f280(pauVar10,(uint)CONCAT71((int7)((ulonglong)pauVar8 >> 8),0x30),
                        (ulonglong)-param_4);
          pauVar10 = (undefined1 (*) [16])(*pauVar10 + -param_4);
        }
        cVar6 = *param_2;
        (*pauVar10)[0] = cVar6;
        pcVar12 = param_2;
        while (cVar6 != '\0') {
          pcVar12 = pcVar12 + 1;
          cVar6 = *pcVar12;
          (*pauVar10)[1] = cVar6;
          pauVar10 = (undefined1 (*) [16])(*pauVar10 + 1);
        }
        goto LAB_140051a48;
      }
    }
    else {
      cVar6 = *param_2;
      (*pauVar10)[0] = cVar6;
      if (cVar6 != '\0') {
        pcVar9 = param_2;
        pauVar8 = pauVar10;
        do {
          cVar6 = pcVar9[1];
          pcVar9 = pcVar9 + 1;
          pauVar10 = (undefined1 (*) [16])(*pauVar8 + 1);
          param_4 = param_4 - 1;
          if (param_4 == 0) {
            if (cVar6 == '\0') {
              (*pauVar10)[0] = 0;
              break;
            }
            do {
              cVar6 = *pcVar12;
              pcVar12 = pcVar12 + 1;
              (*pauVar8)[1] = cVar6;
              pauVar8 = (undefined1 (*) [16])(*pauVar8 + 1);
            } while (cVar6 != '\0');
            cVar6 = *pcVar9;
            pauVar10 = pauVar8;
          }
          (*pauVar10)[0] = cVar6;
          pauVar8 = pauVar10;
        } while (cVar6 != '\0');
        lVar4 = (longlong)(int)param_4;
      }
      if ((undefined1 (*) [16])(*pauVar10 + lVar4) <= pauVar5) {
        if (0 < (int)param_4) {
          FUN_14000f280(pauVar10,0x30,(ulonglong)param_4);
          pauVar10 = (undefined1 (*) [16])(*pauVar10 + param_4);
        }
LAB_140051a7a:
        (*pauVar10)[0] = '\0';
        goto LAB_140051a48;
      }
    }
  }
  pauVar10 = (undefined1 (*) [16])0x0;
LAB_140051a48:
  FUN_140054260((longlong)param_2);
  return pauVar10;
}

