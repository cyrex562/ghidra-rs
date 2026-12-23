
ulonglong FUN_1400a8340(ulonglong *param_1,int param_2,longlong param_3,uint param_4,
                       longlong *param_5)

{
  longlong lVar1;
  short sVar2;
  byte *pbVar3;
  byte bVar4;
  char *pcVar5;
  uint *puVar6;
  longlong *plVar7;
  char cVar8;
  byte bVar9;
  uint uVar10;
  longlong lVar11;
  byte *pbVar12;
  longlong lVar13;
  uint uVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  ulonglong uVar18;
  
  pcVar5 = *(char **)(*param_5 + 0x10);
  cVar8 = *pcVar5;
  if (cVar8 == -0x51) {
    cVar8 = pcVar5[2];
  }
  if (cVar8 == -0x50) {
LAB_1400a838d:
    uVar10 = **(uint **)(pcVar5 + 0x20);
  }
  else {
    uVar10 = 1;
    if (cVar8 == -0x77) {
      pcVar5 = *(char **)(pcVar5 + 0x20);
      goto LAB_1400a838d;
    }
  }
  uVar14 = *(ushort *)(param_3 + 0x60) - param_4;
  if ((int)uVar10 < (int)uVar14) {
    uVar14 = uVar10;
  }
  uVar18 = 1;
  if (1 < (int)uVar14) {
    uVar16 = (ulonglong)param_4;
    uVar18 = 1;
LAB_1400a83d0:
    lVar13 = *(longlong *)(*param_5 + 0x18);
    if ((*(byte *)(lVar13 + 5) & 8) != 0) {
      lVar13 = *(longlong *)(lVar13 + 0x20);
    }
    pbVar3 = *(byte **)(*(longlong *)(*(longlong *)(*param_5 + 0x10) + 0x20) + 8 + uVar18 * 0x20);
    if ((*pbVar3 == 0xa6) && (*(int *)(pbVar3 + 0x2c) == param_2)) {
      sVar2 = *(short *)(pbVar3 + 0x30);
      lVar1 = uVar18 + uVar16;
      if (sVar2 == *(short *)(*(longlong *)(param_3 + 8) + lVar1 * 2)) {
        lVar11 = *(longlong *)(param_3 + 0x38);
        uVar15 = (ulonglong)*(byte *)(lVar11 + lVar1);
        if (*(byte *)(lVar11 + lVar1) == *(byte *)(lVar11 + uVar16)) {
          pbVar12 = *(byte **)(*(longlong *)(lVar13 + 0x20) + 8 + uVar18 * 0x20);
          uVar17 = uVar16;
          puVar6 = FUN_14007bd30((char *)pbVar3,lVar11,uVar15,uVar16);
          bVar9 = (byte)puVar6;
          puVar6 = FUN_14007bd30((char *)pbVar12,lVar11,uVar15,uVar17);
          bVar4 = (byte)puVar6;
          if (((char)bVar9 < 'A') || ((char)bVar4 < 'A')) {
            if ((char)bVar4 < 'A') {
              bVar4 = bVar9;
            }
            bVar4 = bVar4 | 0x40;
          }
          else {
            bVar4 = (0x42 < bVar4) * '\x02' | 0x41;
            if (0x42 < bVar9) {
              bVar4 = 0x43;
            }
          }
          bVar9 = 0x44;
          if ((-1 < sVar2) && (sVar2 < *(short *)(*(longlong *)(param_3 + 0x18) + 0x36))) {
            bVar9 = *(byte *)(*(longlong *)(*(longlong *)(param_3 + 0x18) + 8) + 0xc +
                             (longlong)sVar2 * 0x18);
          }
          if (bVar4 == bVar9) {
            if ((pbVar3[5] & 1) == 0) {
              if (((pbVar12 == (byte *)0x0) || ((pbVar12[5] & 1) == 0)) &&
                 (plVar7 = FUN_140055ee0(param_1,pbVar3), plVar7 != (longlong *)0x0))
              goto LAB_1400a8500;
            }
            else {
              pbVar12 = pbVar3;
            }
            plVar7 = FUN_140055ee0(param_1,pbVar12);
            if (plVar7 != (longlong *)0x0) {
LAB_1400a8500:
              lVar13 = 0;
              do {
                bVar9 = *(byte *)(*plVar7 + lVar13);
                bVar4 = *(byte *)(*(longlong *)(*(longlong *)(param_3 + 0x40) + lVar1 * 8) + lVar13)
                ;
                if (bVar9 == bVar4) {
                  if ((ulonglong)bVar9 == 0) goto code_r0x0001400a8543;
                }
                else if ((&DAT_1400fd2b0)[bVar9] != (&DAT_1400fd2b0)[bVar4]) break;
                lVar13 = lVar13 + 1;
              } while( true );
            }
          }
        }
      }
    }
  }
LAB_1400a855b:
  return uVar18 & 0xffffffff;
code_r0x0001400a8543:
  uVar18 = uVar18 + 1;
  if (uVar18 == uVar14) goto code_r0x0001400a8558;
  goto LAB_1400a83d0;
code_r0x0001400a8558:
  uVar18 = (ulonglong)uVar14;
  goto LAB_1400a855b;
}

