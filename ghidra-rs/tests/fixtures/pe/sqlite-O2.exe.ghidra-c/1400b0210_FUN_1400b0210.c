
longlong FUN_1400b0210(longlong *param_1,longlong *param_2,uint param_3,int *param_4,uint *param_5)

{
  byte bVar1;
  byte bVar2;
  longlong lVar3;
  longlong lVar4;
  uint uVar5;
  char cVar6;
  ulonglong uVar7;
  longlong lVar8;
  longlong lVar9;
  longlong *plVar10;
  longlong lVar11;
  uint uVar12;
  longlong lVar13;
  longlong lVar14;
  bool bVar15;
  
  if (*(char *)((longlong)param_1 + 199) != '\0') {
    uVar12 = 0;
    lVar14 = 0;
    goto joined_r0x0001400b053c;
  }
  lVar13 = *param_1;
  lVar11 = *(longlong *)(*(longlong *)(lVar13 + 0x20) + 0x38);
  lVar9 = param_2[0xb];
  plVar10 = *(longlong **)(lVar11 + 0x40);
  lVar14 = lVar9;
  if (plVar10 != (longlong *)0x0) {
    lVar3 = param_2[0xc];
LAB_1400b02ae:
    lVar4 = plVar10[2];
    if ((*(longlong *)(lVar4 + 0x30) == lVar3) && (*(longlong *)(lVar4 + 8) != 0)) {
      lVar8 = 0;
      do {
        bVar1 = *(byte *)(*(longlong *)(lVar4 + 8) + lVar8);
        if (bVar1 == *(byte *)(*param_2 + lVar8)) {
          if ((ulonglong)bVar1 == 0) goto code_r0x0001400b0312;
        }
        else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[*(byte *)(*param_2 + lVar8)]) break;
        lVar8 = lVar8 + 1;
      } while( true );
    }
    goto LAB_1400b02b8;
  }
LAB_1400b031d:
  if (lVar14 == 0) {
LAB_1400b052f:
    uVar12 = 0;
    lVar14 = 0;
  }
  else {
    if (lVar9 != 0 && (*(byte *)(lVar13 + 0x32) & 4) == 0) {
      if (lVar14 == lVar9) goto LAB_1400b052f;
      lVar13 = lVar14;
      do {
        lVar11 = lVar13;
        lVar13 = *(longlong *)(lVar11 + 0x40);
        if (lVar13 == 0) break;
      } while (lVar13 != lVar9);
      *(undefined8 *)(lVar11 + 0x40) = 0;
    }
    uVar12 = 0;
    lVar13 = lVar14;
    do {
      bVar1 = *(byte *)(lVar13 + 0x10);
      if (param_3 == bVar1) {
        if ((param_4 != (int *)0x0) &&
           (plVar10 = *(longlong **)(lVar13 + 0x20), plVar10 != (longlong *)0x0)) {
          if (0 < (longlong)*param_4) {
            lVar11 = 0;
            do {
              if (0 < (int)*(uint *)(plVar10 + 1)) {
                uVar7 = 0;
LAB_1400b0413:
                lVar9 = 0;
                do {
                  bVar2 = *(byte *)(*(longlong *)(*plVar10 + uVar7 * 0x10) + lVar9);
                  if (bVar2 == *(byte *)(*(longlong *)(param_4 + lVar11 * 8 + 4) + lVar9)) {
                    if ((ulonglong)bVar2 == 0) goto LAB_1400b03a0;
                  }
                  else if ((&DAT_1400fd2b0)[bVar2] !=
                           (&DAT_1400fd2b0)
                           [*(byte *)(*(longlong *)(param_4 + lVar11 * 8 + 4) + lVar9)])
                  goto LAB_1400b0460;
                  lVar9 = lVar9 + 1;
                } while( true );
              }
LAB_1400b0480:
              lVar11 = lVar11 + 1;
            } while (lVar11 != *param_4);
          }
          goto LAB_1400b04a0;
        }
LAB_1400b03a0:
        uVar12 = uVar12 | *(byte *)(lVar13 + 0x11);
      }
      else {
LAB_1400b04a0:
        if (bVar1 == 0x95) {
          *(char *)(lVar13 + 0x10) = (char)param_3;
          bVar15 = *(char *)((longlong)param_2 + 0x3f) != '\x01';
          if (param_3 == 0x7e || bVar15) {
            cVar6 = bVar15 + '\x01';
            uVar5 = bVar15 + 1;
          }
          else {
            FUN_1400117e0(param_1);
            uVar5 = 1;
            cVar6 = '\x01';
          }
          *(char *)(lVar13 + 0x11) = cVar6;
        }
        else {
          if ((((*(char *)(lVar13 + 0x12) == '\0') || (param_3 != 0x80)) || (bVar1 != 0x7e)) ||
             (param_1[0x14] != 0)) goto LAB_1400b03af;
          uVar5 = (uint)*(byte *)(lVar13 + 0x11);
        }
        uVar12 = uVar12 | uVar5;
      }
LAB_1400b03af:
      lVar13 = *(longlong *)(lVar13 + 0x40);
    } while (lVar13 != 0);
  }
joined_r0x0001400b053c:
  if (param_5 != (uint *)0x0) {
    *param_5 = uVar12;
  }
  if (uVar12 == 0) {
    lVar14 = 0;
  }
  return lVar14;
code_r0x0001400b0312:
  if (lVar3 == lVar11) {
LAB_1400b02b8:
    if ((*(char *)(lVar4 + 0x10) != -0x6b) || (*(longlong *)(lVar13 + 0x238) != 0))
    goto LAB_1400b02a3;
    *(longlong *)(lVar4 + 8) = *param_2;
    *(longlong *)(lVar4 + 0x30) = lVar3;
  }
  *(longlong *)(lVar4 + 0x40) = lVar14;
  lVar14 = lVar4;
LAB_1400b02a3:
  plVar10 = (longlong *)*plVar10;
  if (plVar10 == (longlong *)0x0) goto LAB_1400b031d;
  goto LAB_1400b02ae;
LAB_1400b0460:
  uVar7 = uVar7 + 1;
  if (uVar7 == *(uint *)(plVar10 + 1)) goto LAB_1400b0480;
  goto LAB_1400b0413;
}

