
void FUN_1400c5590(undefined8 *param_1,undefined8 param_2,longlong *param_3)

{
  char cVar1;
  ushort uVar2;
  longlong lVar3;
  ushort uVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  ulonglong *puVar8;
  undefined8 uVar9;
  char *pcVar10;
  int iVar11;
  ulonglong *puVar12;
  ulonglong *puVar13;
  longlong *plVar14;
  ulonglong *puVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  uint uVar18;
  char *pcVar19;
  ulonglong *puVar20;
  ulonglong *local_58;
  ulonglong *local_50;
  
  puVar13 = (ulonglong *)*param_3;
  puVar8 = (ulonglong *)param_3[1];
  uVar2 = (ushort)puVar13[1];
  uVar16 = puVar8[1];
  puVar15 = (ulonglong *)(ulonglong)(ushort)uVar16;
  uVar17 = 1L << ((byte)puVar13[1] & 0x3f);
  puVar12 = (ulonglong *)(uVar17 | 1L << ((ulonglong)puVar15 & 0x3f));
  if (((ulonglong)puVar12 & 0xaaaaaaaaaaaaaaaa) != 0) {
    return;
  }
  if (((uVar2 & 2) == 0) || (*(char *)((longlong)puVar13 + 10) != '\x01')) {
    if ((uVar2 & 0x10) == 0) {
      iVar5 = 0;
      if ((uVar2 & 1) == 0) {
        puVar20 = puVar13;
        iVar5 = FUN_1400330e0(puVar13,1);
        puVar8 = (ulonglong *)param_3[1];
        puVar15 = (ulonglong *)(ulonglong)(ushort)puVar8[1];
        puVar12 = puVar13;
        puVar13 = puVar20;
      }
    }
    else {
      iVar5 = *(int *)((longlong)puVar13 + 0xc);
      if ((uVar2 & 0x4000) != 0) {
        iVar5 = iVar5 + (int)*puVar13;
      }
    }
  }
  else {
    iVar5 = *(int *)((longlong)puVar13 + 0xc);
  }
  if ((((ulonglong)puVar15 & 2) == 0) || (*(char *)((longlong)puVar8 + 10) != '\x01')) {
    if (((ulonglong)puVar15 & 0x10) != 0) {
      iVar7 = *(int *)((longlong)puVar8 + 0xc);
      puVar12 = puVar15;
      if (((ulonglong)puVar15 & 0x4000) != 0) {
        iVar7 = iVar7 + (int)*puVar8;
      }
      goto LAB_1400c5688;
    }
    if (((ulonglong)puVar15 & 1) == 0) {
      puVar15 = (ulonglong *)CONCAT71((int7)((ulonglong)puVar15 >> 8),1);
      iVar7 = FUN_1400330e0(puVar8,1);
      puVar12 = puVar8;
      goto LAB_1400c5688;
    }
LAB_1400c56e5:
    uVar16 = 1;
    local_50 = (ulonglong *)0x0;
    local_58 = (ulonglong *)0x0;
  }
  else {
    iVar7 = *(int *)((longlong)puVar8 + 0xc);
LAB_1400c5688:
    if (iVar7 < 1) goto LAB_1400c56e5;
    uVar17 = 1L << ((byte)uVar16 & 0x3f) | uVar17;
    if ((uVar17 & 0xfffefffffffefffe) != 0) {
      puVar8 = (ulonglong *)*param_3;
      if ((uVar17 & 0x1000000010001) == 0) {
        if (puVar8 == (ulonglong *)0x0) {
LAB_1400c5797:
          pcVar19 = (char *)0x0;
        }
        else if (((~(uint)puVar8[1] & 0x202) == 0) && (*(char *)((longlong)puVar8 + 10) == '\x01'))
        {
          pcVar19 = (char *)puVar8[2];
        }
        else {
          if (((uint)puVar8[1] & 1) != 0) goto LAB_1400c5797;
          pcVar19 = (char *)FUN_140033110(puVar8,1);
        }
        puVar13 = (ulonglong *)param_3[1];
        if (puVar13 != (ulonglong *)0x0) {
          if (((~(uint)puVar13[1] & 0x202) == 0) && (*(char *)((longlong)puVar13 + 10) == '\x01')) {
            pcVar10 = (char *)puVar13[2];
            if (pcVar10 != (char *)0x0) goto LAB_1400c5732;
          }
          else if (((uint)puVar13[1] & 1) == 0) {
            pcVar10 = (char *)FUN_140033110(puVar13,1);
            goto LAB_1400c5726;
          }
        }
LAB_1400c57d7:
        local_50 = (ulonglong *)0x0;
      }
      else {
        if (puVar8 == (ulonglong *)0x0) goto LAB_1400c57d7;
        plVar14 = param_3;
        uVar9 = FUN_1400020d0(puVar12,puVar15,param_3,(longlong)puVar13);
        if (((int)uVar9 != 0) ||
           (puVar12 = (ulonglong *)FUN_140002c10(0x38), puVar12 == (ulonglong *)0x0)) {
          local_50 = (ulonglong *)0x0;
LAB_1400c56da:
          puVar12 = (ulonglong *)0x0;
          goto LAB_1400c57e1;
        }
        puVar12[4] = 0;
        puVar12[5] = 0;
        puVar12[2] = 0;
        puVar12[3] = 0;
        *puVar12 = 0;
        puVar12[1] = 0;
        puVar12[6] = 0;
        uVar16 = puVar8[1];
        *puVar12 = *puVar8;
        puVar12[1] = uVar16;
        puVar12[2] = puVar8[2];
        uVar2 = (ushort)puVar12[1];
        uVar4 = uVar2 & 0xfbff;
        *(ushort *)(puVar12 + 1) = uVar4;
        puVar12[5] = 0;
        if ((uVar2 & 0x12) == 0) {
LAB_1400c59c4:
          local_50 = puVar12;
          if (((~uVar4 & 0x202) == 0) && (*(char *)((longlong)puVar12 + 10) == '\x01')) {
            pcVar19 = (char *)puVar12[2];
          }
          else {
            if ((uVar4 & 1) != 0) goto LAB_1400c56da;
            puVar15 = (ulonglong *)CONCAT71((int7)((ulonglong)puVar15 >> 8),1);
            pcVar19 = (char *)FUN_140033110(puVar12,1);
          }
          if (pcVar19 != (char *)0x0) {
            uVar16 = puVar12[1];
            if (((uVar16 & 2) == 0) || (*(char *)((longlong)puVar12 + 10) != '\x01')) {
              if ((uVar16 & 0x10) == 0) {
                iVar5 = 0;
                if ((uVar16 & 1) == 0) {
                  puVar15 = (ulonglong *)CONCAT71((int7)((ulonglong)puVar15 >> 8),1);
                  iVar5 = FUN_1400330e0(puVar12,1);
                }
              }
              else {
                iVar5 = *(int *)((longlong)puVar12 + 0xc);
                if ((uVar16 & 0x4000) != 0) {
                  iVar5 = iVar5 + (int)*puVar12;
                }
              }
            }
            else {
              iVar5 = *(int *)((longlong)puVar12 + 0xc);
            }
            puVar8 = (ulonglong *)param_3[1];
            if (puVar8 != (ulonglong *)0x0) {
              uVar9 = FUN_1400020d0(param_3,puVar15,plVar14,(longlong)puVar13);
              if (((int)uVar9 == 0) &&
                 (puVar12 = (ulonglong *)FUN_140002c10(0x38), puVar12 != (ulonglong *)0x0)) {
                puVar12[4] = 0;
                puVar12[5] = 0;
                puVar12[2] = 0;
                puVar12[3] = 0;
                *puVar12 = 0;
                puVar12[1] = 0;
                puVar12[6] = 0;
                uVar16 = puVar8[1];
                *puVar12 = *puVar8;
                puVar12[1] = uVar16;
                puVar12[2] = puVar8[2];
                uVar2 = (ushort)puVar12[1];
                uVar4 = uVar2 & 0xfbff;
                *(ushort *)(puVar12 + 1) = uVar4;
                puVar12[5] = 0;
                if ((uVar2 & 0x12) != 0) {
                  *(ushort *)(puVar12 + 1) = uVar2 & 0xe3ff | 0x1000;
                  uVar9 = FUN_14000d550((longlong *)puVar12);
                  if ((int)uVar9 != 0) goto LAB_1400c58fe;
                  uVar4 = (ushort)puVar12[1];
                }
                if (((~uVar4 & 0x202) == 0) && (*(char *)((longlong)puVar12 + 10) == '\x01')) {
                  pcVar10 = (char *)puVar12[2];
                }
                else {
                  if ((uVar4 & 1) != 0) goto LAB_1400c57e1;
                  pcVar10 = (char *)FUN_140033110(puVar12,1);
                }
                if (pcVar10 == (char *)0x0) goto LAB_1400c57e1;
                uVar16 = puVar12[1];
                local_58 = puVar12;
                if (((uVar16 & 2) == 0) || (*(char *)((longlong)puVar12 + 10) != '\x01')) {
                  if ((uVar16 & 0x10) == 0) {
                    if ((uVar16 & 1) == 0) {
                      iVar7 = FUN_1400330e0(puVar12,1);
                    }
                    else {
                      iVar7 = 0;
                    }
                  }
                  else {
                    iVar7 = *(int *)((longlong)puVar12 + 0xc);
                    if ((uVar16 & 0x4000) != 0) {
                      iVar7 = iVar7 + (int)*puVar12;
                    }
                  }
                }
                else {
                  iVar7 = *(int *)((longlong)puVar12 + 0xc);
                }
                goto LAB_1400c5913;
              }
              goto LAB_1400c57df;
            }
          }
          goto LAB_1400c56da;
        }
        *(ushort *)(puVar12 + 1) = uVar2 & 0xe3ff | 0x1000;
        uVar9 = FUN_14000d550((longlong *)puVar12);
        if ((int)uVar9 == 0) {
          uVar4 = (ushort)puVar12[1];
          goto LAB_1400c59c4;
        }
        local_50 = (ulonglong *)0x0;
LAB_1400c58fe:
        FUN_14000d600((longlong *)puVar12);
      }
LAB_1400c57df:
      puVar12 = (ulonglong *)0x0;
LAB_1400c57e1:
      plVar14 = (longlong *)*param_1;
      if ((*(byte *)((longlong)plVar14 + 9) & 0x24) == 0) {
        *(undefined2 *)(plVar14 + 1) = 1;
      }
      else {
        FUN_140032c20(plVar14);
        plVar14 = (longlong *)*param_1;
      }
      *(undefined4 *)((longlong)param_1 + 0x24) = 7;
      lVar3 = plVar14[5];
      local_58 = puVar12;
      if ((*(char *)(lVar3 + 99) == '\0') && (*(char *)(lVar3 + 100) == '\0')) {
        *(undefined1 *)(lVar3 + 99) = 1;
        if (0 < *(int *)(lVar3 + 0xe4)) {
          *(undefined4 *)(lVar3 + 0x198) = 1;
        }
        *(int *)(lVar3 + 0x1a0) = *(int *)(lVar3 + 0x1a0) + 1;
        *(undefined2 *)(lVar3 + 0x1a4) = 0;
        if (*(longlong *)(lVar3 + 0x160) != 0) {
          *(undefined4 *)(*(longlong *)(lVar3 + 0x160) + 0x18) = 7;
        }
      }
      goto LAB_1400c5850;
    }
    pcVar19 = (char *)FUN_14000d060((ulonglong *)*param_3);
    pcVar10 = (char *)FUN_14000d060((ulonglong *)param_3[1]);
LAB_1400c5726:
    if (pcVar10 == (char *)0x0) goto LAB_1400c57d7;
LAB_1400c5732:
    local_50 = (ulonglong *)0x0;
    if (iVar5 != 0) {
      local_58 = (ulonglong *)0x0;
      puVar12 = (ulonglong *)0x0;
      if (pcVar19 != (char *)0x0) goto LAB_1400c5913;
      goto LAB_1400c57e1;
    }
    local_58 = (ulonglong *)0x0;
LAB_1400c5913:
    if (iVar5 < iVar7) {
      uVar16 = 0;
    }
    else {
      cVar1 = *pcVar10;
      uVar18 = 1;
      do {
        if ((*pcVar19 == cVar1) &&
           (iVar6 = FUN_1400d1db0((longlong)pcVar19,(longlong)pcVar10,(longlong)iVar7), iVar6 == 0))
        goto LAB_1400c59ab;
        uVar18 = uVar18 + 1;
        iVar6 = iVar5 + 1;
        do {
          iVar11 = iVar6;
          pcVar19 = pcVar19 + 1;
          if ((uVar17 & 0xfffefffffffefffe) == 0) {
            iVar6 = iVar5;
            break;
          }
          iVar6 = iVar11 + -1;
        } while (*pcVar19 < -0x40);
        iVar5 = iVar11 + -2;
      } while (iVar7 < iVar6);
      uVar18 = 0;
LAB_1400c59ab:
      uVar16 = (ulonglong)uVar18;
    }
  }
  puVar13 = (ulonglong *)*param_1;
  if ((*(byte *)((longlong)puVar13 + 9) & 0x24) == 0) {
    *puVar13 = uVar16;
    *(undefined2 *)(puVar13 + 1) = 4;
  }
  else {
    FUN_140034420((longlong *)puVar13,uVar16);
  }
LAB_1400c5850:
  FUN_14000d600((longlong *)local_50);
  FUN_14000d600((longlong *)local_58);
  return;
}

