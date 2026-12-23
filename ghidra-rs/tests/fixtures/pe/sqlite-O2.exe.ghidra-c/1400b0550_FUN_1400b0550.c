
undefined4 FUN_1400b0550(longlong *param_1,longlong *param_2,longlong param_3,int param_4)

{
  byte bVar1;
  int iVar2;
  byte *pbVar3;
  bool bVar4;
  undefined4 uVar5;
  uint uVar6;
  longlong *plVar7;
  byte *pbVar8;
  byte bVar9;
  longlong lVar10;
  longlong lVar11;
  uint *puVar12;
  uint *puVar13;
  longlong lVar14;
  longlong lVar15;
  longlong lVar16;
  
  if (((*(byte *)(*param_1 + 0x31) & 0x40) != 0) && (*(char *)((longlong)param_2 + 0x3f) == '\0')) {
    if (param_3 == 0) {
      pbVar3 = (byte *)*param_2;
      lVar15 = param_2[0xc];
      puVar13 = (uint *)(lVar15 + 0x50);
      if (*(longlong *)(lVar15 + 0x60) == 0) {
        puVar12 = (uint *)(lVar15 + 0x54);
      }
      else {
        bVar9 = *pbVar3;
        if (bVar9 == 0) {
          uVar6 = 0;
        }
        else {
          uVar6 = 0;
          pbVar8 = pbVar3;
          do {
            pbVar8 = pbVar8 + 1;
            uVar6 = ((byte)(&DAT_1400fd2b0)[bVar9] + uVar6) * -0x61c8864f;
            bVar9 = *pbVar8;
          } while (bVar9 != 0);
        }
        puVar13 = (uint *)(*(longlong *)(lVar15 + 0x60) +
                          ((ulonglong)uVar6 % (ulonglong)*puVar13) * 0x10);
        puVar12 = puVar13;
      }
      uVar6 = *puVar12;
      puVar12 = (uint *)&DAT_14011eb38;
      if (uVar6 != 0) {
        puVar13 = puVar13 + 2;
LAB_1400b08d7:
        puVar13 = *(uint **)puVar13;
        uVar6 = uVar6 - 1;
        lVar15 = 0;
        do {
          bVar9 = *(byte *)(*(longlong *)(puVar13 + 6) + lVar15);
          if (bVar9 == pbVar3[lVar15]) {
            if ((ulonglong)bVar9 == 0) {
              puVar12 = puVar13;
              break;
            }
          }
          else if ((&DAT_1400fd2b0)[bVar9] != (&DAT_1400fd2b0)[pbVar3[lVar15]]) goto LAB_1400b0914;
          lVar15 = lVar15 + 1;
        } while( true );
      }
LAB_1400b091d:
      if (*(longlong *)(puVar12 + 4) != 0) {
        return 1;
      }
      if (param_2[9] != 0) {
        return 1;
      }
    }
    else {
      lVar15 = param_2[9];
      if (lVar15 != 0) {
        uVar5 = 1;
        bVar4 = false;
LAB_1400b05cd:
        if (0 < (longlong)*(int *)(lVar15 + 0x28)) {
          lVar11 = 0;
          do {
            iVar2 = *(int *)(lVar15 + 0x40 + lVar11);
            if ((-1 < *(int *)(param_3 + (longlong)iVar2 * 4)) ||
               ((param_4 != 0 && (iVar2 == *(short *)((longlong)param_2 + 0x34))))) {
              lVar11 = *(longlong *)(lVar15 + 0x10);
              bVar4 = true;
              if (*param_2 == 0) {
                if (lVar11 == 0) goto LAB_1400b05ae;
              }
              else if (lVar11 != 0) {
                lVar10 = 0;
                goto LAB_1400b062f;
              }
              break;
            }
            lVar11 = lVar11 + 0x10;
          } while ((longlong)*(int *)(lVar15 + 0x28) * 0x10 != lVar11);
        }
        goto LAB_1400b05c0;
      }
      bVar4 = false;
      uVar5 = 1;
LAB_1400b06b8:
      pbVar3 = (byte *)*param_2;
      lVar15 = param_2[0xc];
      puVar13 = (uint *)(lVar15 + 0x50);
      if (*(longlong *)(lVar15 + 0x60) == 0) {
        puVar12 = (uint *)(lVar15 + 0x54);
      }
      else {
        bVar9 = *pbVar3;
        if (bVar9 == 0) {
          uVar6 = 0;
        }
        else {
          uVar6 = 0;
          pbVar8 = pbVar3;
          do {
            pbVar8 = pbVar8 + 1;
            uVar6 = ((byte)(&DAT_1400fd2b0)[bVar9] + uVar6) * -0x61c8864f;
            bVar9 = *pbVar8;
          } while (bVar9 != 0);
        }
        puVar12 = (uint *)(*(longlong *)(lVar15 + 0x60) +
                          ((ulonglong)uVar6 % (ulonglong)*puVar13) * 0x10);
        puVar13 = puVar12;
      }
      uVar6 = *puVar12;
      puVar12 = (uint *)&DAT_14011eb38;
      if (uVar6 != 0) {
        puVar13 = puVar13 + 2;
LAB_1400b074a:
        puVar13 = *(uint **)puVar13;
        uVar6 = uVar6 - 1;
        lVar15 = 0;
        do {
          bVar9 = *(byte *)(*(longlong *)(puVar13 + 6) + lVar15);
          if (bVar9 == pbVar3[lVar15]) {
            if ((ulonglong)bVar9 == 0) {
              puVar12 = puVar13;
              break;
            }
          }
          else if ((&DAT_1400fd2b0)[bVar9] != (&DAT_1400fd2b0)[pbVar3[lVar15]]) goto LAB_1400b0785;
          lVar15 = lVar15 + 1;
        } while( true );
      }
LAB_1400b078e:
      for (lVar15 = *(longlong *)(puVar12 + 4); lVar15 != 0; lVar15 = *(longlong *)(lVar15 + 0x18))
      {
        if (0 < (longlong)*(int *)(lVar15 + 0x28)) {
          lVar11 = 0;
          do {
            if (0 < *(short *)((longlong)param_2 + 0x36)) {
              lVar10 = *(longlong *)(lVar15 + 0x48 + lVar11 * 0x10);
              lVar16 = 0;
              do {
                if ((-1 < *(int *)(param_3 + lVar16 * 4)) ||
                   ((param_4 != 0 && (lVar16 == *(short *)((longlong)param_2 + 0x34))))) {
                  plVar7 = (longlong *)(lVar16 * 0x18 + param_2[1]);
                  if (lVar10 != 0) {
                    lVar14 = 0;
                    do {
                      bVar9 = *(byte *)(*plVar7 + lVar14);
                      bVar1 = *(byte *)(lVar10 + lVar14);
                      if (bVar9 == bVar1) {
                        if ((ulonglong)bVar9 == 0) goto LAB_1400b07b0;
                      }
                      else if ((&DAT_1400fd2b0)[bVar9] != (&DAT_1400fd2b0)[bVar1])
                      goto LAB_1400b0806;
                      lVar14 = lVar14 + 1;
                    } while( true );
                  }
                  if ((*(byte *)((longlong)plVar7 + 0x12) & 1) != 0) {
LAB_1400b07b0:
                    bVar4 = true;
                    if (*(char *)(lVar15 + 0x2e) != '\0') {
                      return 2;
                    }
                    goto LAB_1400b07c1;
                  }
                }
LAB_1400b0806:
                lVar16 = lVar16 + 1;
              } while (lVar16 != *(short *)((longlong)param_2 + 0x36));
            }
            lVar11 = lVar11 + 1;
          } while (lVar11 != *(int *)(lVar15 + 0x28));
        }
LAB_1400b07c1:
      }
      if (bVar4) {
        return uVar5;
      }
    }
  }
  return 0;
LAB_1400b0914:
  if (uVar6 == 0) goto LAB_1400b091d;
  goto LAB_1400b08d7;
LAB_1400b062f:
  bVar9 = *(byte *)(*param_2 + lVar10);
  if (bVar9 == *(byte *)(lVar11 + lVar10)) {
    if ((ulonglong)bVar9 == 0) goto LAB_1400b05ae;
  }
  else if ((&DAT_1400fd2b0)[bVar9] != (&DAT_1400fd2b0)[*(byte *)(lVar11 + lVar10)])
  goto LAB_1400b05c0;
  lVar10 = lVar10 + 1;
  goto LAB_1400b062f;
LAB_1400b05ae:
  bVar4 = true;
  uVar5 = 2;
LAB_1400b05c0:
  lVar15 = *(longlong *)(lVar15 + 8);
  if (lVar15 == 0) goto LAB_1400b06b8;
  goto LAB_1400b05cd;
LAB_1400b0785:
  if (uVar6 == 0) goto LAB_1400b078e;
  goto LAB_1400b074a;
}

