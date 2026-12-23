
void FUN_14006fb90(longlong *param_1,int *param_2,int param_3)

{
  byte bVar1;
  longlong *plVar2;
  byte *pbVar3;
  bool bVar4;
  uint uVar5;
  longlong *plVar6;
  longlong lVar7;
  int iVar8;
  byte *pbVar9;
  uint *puVar10;
  ulonglong uVar11;
  uint uVar12;
  byte bVar13;
  uint *puVar14;
  longlong lVar15;
  longlong lVar16;
  longlong lVar17;
  
  plVar2 = (longlong *)*param_1;
  if (*(char *)((longlong)plVar2 + 99) == '\0') {
    if (*(char *)((longlong)plVar2 + 0xc5) == '\0') {
      uVar12 = *(uint *)((longlong)plVar2 + 0x2c);
      lVar17 = *(longlong *)(plVar2[4] + 0x18);
      *(undefined1 *)(plVar2 + 0xc) = *(undefined1 *)(lVar17 + 0x71);
      if (((*(byte *)(lVar17 + 0x72) & 1) == 0) &&
         (uVar5 = FUN_140043ae0(plVar2,0,(ulonglong *)(param_1 + 1),(longlong *)0x0), uVar5 != 0)) {
LAB_14006fed8:
        *(uint *)(param_1 + 3) = uVar5;
        *(int *)(param_1 + 6) = (int)param_1[6] + 1;
        goto LAB_14006ff11;
      }
      uVar11 = (ulonglong)(int)plVar2[5];
      if (1 < (longlong)uVar11) {
        lVar17 = uVar11 * 0x20 + -8;
        do {
          if (((*(byte *)(*(longlong *)(plVar2[4] + lVar17) + 0x72) & 1) == 0) &&
             (uVar5 = FUN_140043ae0(plVar2,(ulonglong)((int)uVar11 - 1),(ulonglong *)(param_1 + 1),
                                    (longlong *)0x0), uVar5 != 0)) goto LAB_14006fed8;
          lVar17 = lVar17 + -0x20;
          bVar4 = 2 < uVar11;
          uVar11 = uVar11 - 1;
        } while (bVar4);
      }
      if ((uVar12 & 1) == 0) {
        *(byte *)((longlong)plVar2 + 0x2c) = *(byte *)((longlong)plVar2 + 0x2c) & 0xfe;
      }
      if (*(char *)((longlong)plVar2 + 0x6b) != '\0') {
        *(byte *)((longlong)plVar2 + 0x2c) = *(byte *)((longlong)plVar2 + 0x2c) | 0x10;
      }
    }
    lVar17 = *(longlong *)(param_2 + 4);
    if (0 < (int)*(uint *)(plVar2 + 5)) {
      pbVar3 = *(byte **)(param_2 + 6);
      uVar12 = 0;
LAB_14006fc1a:
      uVar11 = (ulonglong)(uVar12 ^ uVar12 < 2);
      if (lVar17 != 0) {
        lVar15 = 0;
        do {
          bVar13 = *(byte *)(*(longlong *)(plVar2[4] + uVar11 * 0x20) + lVar15);
          if (bVar13 == *(byte *)(lVar17 + lVar15)) {
            if ((ulonglong)bVar13 == 0) break;
          }
          else if ((&DAT_1400fd2b0)[bVar13] != (&DAT_1400fd2b0)[*(byte *)(lVar17 + lVar15)]) {
            if (uVar12 != uVar12 < 2) goto LAB_14006fc0d;
            lVar15 = 0;
            goto LAB_14006fce3;
          }
          lVar15 = lVar15 + 1;
        } while( true );
      }
LAB_14006fc63:
      lVar15 = *(longlong *)(plVar2[4] + 0x18 + uVar11 * 0x20);
      puVar14 = (uint *)(lVar15 + 0x38);
      if (*(longlong *)(lVar15 + 0x48) == 0) {
        puVar10 = (uint *)(lVar15 + 0x3c);
      }
      else {
        bVar13 = *pbVar3;
        uVar5 = 0;
        if (bVar13 != 0) {
          pbVar9 = pbVar3;
          do {
            pbVar9 = pbVar9 + 1;
            uVar5 = ((byte)(&DAT_1400fd2b0)[bVar13] + uVar5) * -0x61c8864f;
            bVar13 = *pbVar9;
          } while (bVar13 != 0);
        }
        puVar14 = (uint *)(*(longlong *)(lVar15 + 0x48) +
                          ((ulonglong)uVar5 % (ulonglong)*puVar14) * 0x10);
        puVar10 = puVar14;
      }
      uVar5 = *puVar10;
      puVar10 = (uint *)&DAT_14011eb38;
      if (uVar5 != 0) {
        puVar10 = puVar14 + 2;
LAB_14006fd20:
        puVar10 = *(uint **)puVar10;
        uVar5 = uVar5 - 1;
        lVar15 = 0;
        do {
          bVar13 = *(byte *)(*(longlong *)(puVar10 + 6) + lVar15);
          if (bVar13 == pbVar3[lVar15]) {
            if ((ulonglong)bVar13 == 0) break;
          }
          else if ((&DAT_1400fd2b0)[bVar13] != (&DAT_1400fd2b0)[pbVar3[lVar15]]) goto LAB_14006fd60;
          lVar15 = lVar15 + 1;
        } while( true );
      }
      goto LAB_14006fc00;
    }
LAB_14006fd70:
    if (param_3 == 0) {
      FUN_1400117e0(param_1);
    }
    else {
      lVar15 = *param_1;
      iVar8 = *(int *)(lVar15 + 0x28);
      if (0 < iVar8) {
        lVar16 = 0;
        do {
          if (*(longlong *)(*(longlong *)(lVar15 + 0x20) + 8 + lVar16 * 0x20) != 0) {
            if (lVar17 != 0) {
              lVar7 = 0;
              do {
                bVar13 = *(byte *)(lVar17 + lVar7);
                bVar1 = *(byte *)(*(longlong *)(*(longlong *)(lVar15 + 0x20) + lVar16 * 0x20) +
                                 lVar7);
                if (bVar13 == bVar1) {
                  if ((ulonglong)bVar13 == 0) break;
                }
                else if ((&DAT_1400fd2b0)[bVar13] != (&DAT_1400fd2b0)[bVar1]) goto LAB_14006fdc4;
                lVar7 = lVar7 + 1;
              } while( true );
            }
            plVar6 = (longlong *)param_1[0x14];
            if ((longlong *)param_1[0x14] == (longlong *)0x0) {
              plVar6 = param_1;
            }
            if (((*(uint *)((longlong)plVar6 + 0x74) >> ((uint)lVar16 & 0x1f) & 1) == 0) &&
               (*(uint *)((longlong)plVar6 + 0x74) =
                     *(uint *)((longlong)plVar6 + 0x74) | 1 << ((byte)lVar16 & 0x1f), lVar16 == 1))
            {
              FUN_140020ab0(plVar6);
              iVar8 = *(int *)(lVar15 + 0x28);
            }
          }
LAB_14006fdc4:
          lVar16 = lVar16 + 1;
        } while (lVar16 < iVar8);
      }
    }
    *(undefined1 *)((longlong)param_1 + 0x1d) = 1;
  }
LAB_14006ff11:
  FUN_1400504b0((longlong)plVar2,param_2);
  return;
LAB_14006fce3:
  bVar13 = (&DAT_1400ff83a)[lVar15];
  if (bVar13 == *(byte *)(lVar17 + lVar15)) {
    if ((ulonglong)bVar13 == 0) goto LAB_14006fc63;
  }
  else if ((&DAT_1400fd2b0)[bVar13] != (&DAT_1400fd2b0)[*(byte *)(lVar17 + lVar15)])
  goto LAB_14006fc0d;
  lVar15 = lVar15 + 1;
  goto LAB_14006fce3;
LAB_14006fd60:
  if (uVar5 == 0) goto code_r0x00014006fd64;
  goto LAB_14006fd20;
code_r0x00014006fd64:
  puVar10 = (uint *)&DAT_14011eb38;
LAB_14006fc00:
  if (*(undefined8 **)(puVar10 + 4) != (undefined8 *)0x0) {
    FUN_14008c860(param_1,*(undefined8 **)(puVar10 + 4));
    goto LAB_14006ff11;
  }
LAB_14006fc0d:
  uVar12 = uVar12 + 1;
  if (uVar12 == *(uint *)(plVar2 + 5)) goto LAB_14006fd70;
  goto LAB_14006fc1a;
}

