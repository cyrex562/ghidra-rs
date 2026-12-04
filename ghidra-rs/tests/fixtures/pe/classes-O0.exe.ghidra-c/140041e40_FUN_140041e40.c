
char * FUN_140041e40(longlong *param_1)

{
  ushort *puVar1;
  char *pcVar2;
  longlong *plVar3;
  longlong *plVar4;
  undefined8 uVar5;
  char *pcVar6;
  char *pcVar7;
  char *pcVar8;
  int iVar9;
  undefined1 **ppuVar10;
  char *pcVar11;
  longlong lVar12;
  bool bVar13;
  char *local_128;
  undefined8 local_120;
  undefined *local_118;
  undefined8 local_110;
  undefined *local_108;
  undefined8 local_100;
  char *local_f8;
  undefined8 local_f0;
  char *local_e8;
  undefined8 local_e0;
  char *local_d8;
  undefined8 local_d0;
  char *local_c8;
  undefined8 local_c0;
  undefined *local_b8;
  undefined8 local_b0;
  undefined *local_a8;
  undefined8 local_a0;
  undefined *local_98;
  undefined8 local_90;
  undefined *local_88;
  undefined8 local_80;
  undefined *local_78;
  undefined8 local_70;
  undefined *local_68;
  undefined8 local_60;
  char *local_58;
  undefined8 local_50;
  char *local_48;
  undefined8 local_40;
  undefined1 **local_38;
  undefined8 local_30;
  longlong local_28;
  
  pcVar7 = (char *)*param_1;
  pcVar6 = (char *)param_1[1];
  if ((pcVar7 == pcVar6) || (*pcVar7 != 'L')) goto switchD_140041e97_caseD_54;
  puVar1 = (ushort *)(pcVar7 + 1);
  *param_1 = (longlong)puVar1;
  ppuVar10 = (undefined1 **)(pcVar6 + -(longlong)puVar1);
  if (ppuVar10 == (undefined1 **)0x0) {
switchD_140041e97_caseD_42:
    local_38 = FUN_14003ae30(param_1,pcVar7,pcVar6,ppuVar10);
    if (local_38 != (undefined1 **)0x0) {
      local_30 = (undefined1 **)*param_1;
      pcVar7 = (char *)param_1[1];
      pcVar6 = (char *)local_30;
      if ((local_30 != (undefined1 **)pcVar7) && (*(char *)local_30 == 'n')) {
        pcVar6 = (char *)((longlong)local_30 + 1);
        *param_1 = (longlong)pcVar6;
      }
      if ((pcVar7 != pcVar6) && ((int)*pcVar6 - 0x30U < 10)) {
        do {
          if (9 < (int)*pcVar6 - 0x30U) {
            pcVar8 = pcVar6;
            goto LAB_140041f5f;
          }
          pcVar6 = pcVar6 + 1;
          *param_1 = (longlong)pcVar6;
        } while (pcVar6 != pcVar7);
        pcVar8 = pcVar7;
LAB_140041f5f:
        local_28 = (longlong)pcVar8 - (longlong)local_30;
        if (local_28 == 0) {
          return (char *)0x0;
        }
        if (pcVar6 == pcVar7) {
          return (char *)0x0;
        }
        if (*pcVar6 == 'E') {
          *param_1 = (longlong)(pcVar6 + 1);
          pcVar6 = (char *)FUN_140046920((longlong)param_1,&local_38,&local_30,local_30);
          return pcVar6;
        }
      }
    }
    goto switchD_140041e97_caseD_54;
  }
  switch((char)*puVar1) {
  case 'A':
    local_30 = FUN_14003ae30(param_1,pcVar7,pcVar6,ppuVar10);
    if (((local_30 != (undefined1 **)0x0) &&
        (pcVar7 = (char *)*param_1, pcVar7 != (char *)param_1[1])) && (*pcVar7 == 'E')) {
      *param_1 = (longlong)(pcVar7 + 1);
      pcVar6 = (char *)FUN_140045fd0((longlong)param_1,&local_30,pcVar6,ppuVar10);
      return pcVar6;
    }
    goto switchD_140041e97_caseD_54;
  default:
    goto switchD_140041e97_caseD_42;
  case 'D':
    if (((undefined1 **)0x1 < ppuVar10) && (*puVar1 == 0x6e44)) {
      pcVar8 = pcVar7 + 3;
      *param_1 = (longlong)pcVar8;
      if ((pcVar8 != pcVar6) && (*pcVar8 == '0')) {
        pcVar8 = pcVar7 + 4;
        *param_1 = (longlong)pcVar8;
      }
      if ((pcVar8 != pcVar6) && (*pcVar8 == 'E')) {
        *param_1 = (longlong)(pcVar8 + 1);
        pcVar6 = (char *)FUN_140046070((longlong)param_1,0x140064f73,pcVar6,ppuVar10);
        return pcVar6;
      }
    }
  case 'T':
    goto switchD_140041e97_caseD_54;
  case 'U':
    if (((undefined1 **)0x1 < ppuVar10) && (pcVar7[2] == 'l')) {
      local_30 = (undefined1 **)FUN_140046130(param_1,0,pcVar6,ppuVar10);
      if (local_30 == (undefined1 **)0x0) {
        return (char *)0x0;
      }
      pcVar7 = (char *)*param_1;
      if ((pcVar7 != (char *)param_1[1]) && (*pcVar7 == 'E')) {
        *param_1 = (longlong)(pcVar7 + 1);
        pcVar6 = (char *)FUN_140046880((longlong)param_1,&local_30,pcVar6,ppuVar10);
        return pcVar6;
      }
    }
    goto switchD_140041e97_caseD_54;
  case '_':
    if (((undefined1 **)0x1 < ppuVar10) && (*puVar1 == 0x5a5f)) {
      *param_1 = (longlong)(pcVar7 + 3);
      pcVar6 = (char *)FUN_14003a260(param_1,pcVar7 + 3,pcVar6,(ulonglong)ppuVar10);
      if ((pcVar6 != (char *)0x0) &&
         ((pcVar7 = (char *)*param_1, pcVar7 != (char *)param_1[1] && (*pcVar7 == 'E')))) {
        *param_1 = (longlong)(pcVar7 + 1);
        return pcVar6;
      }
    }
    goto switchD_140041e97_caseD_54;
  case 'a':
    *param_1 = (longlong)(pcVar7 + 2);
    local_f8 = "signed char";
    local_f0 = 0xb;
    pcVar6 = (char *)FUN_140045de0(param_1,&local_f8);
    break;
  case 'b':
    if (((undefined1 **)0x2 < ppuVar10) &&
       (pcVar6 = (char *)(ulonglong)(*puVar1 ^ 0x3062),
       pcVar7[3] == 'E' && (short)(*puVar1 ^ 0x3062) == 0)) {
      *param_1 = (longlong)(pcVar7 + 4);
      local_30 = (undefined1 **)((ulonglong)local_30._4_4_ << 0x20);
      pcVar6 = (char *)FUN_140045f30((longlong)param_1,(int *)&local_30,pcVar6,ppuVar10);
      return pcVar6;
    }
    local_118 = &DAT_140064f0e;
    local_110 = 3;
    uVar5 = FUN_14003a210(param_1,(longlong *)&local_118);
    if ((char)uVar5 != '\0') {
      local_30 = (undefined1 **)CONCAT44(local_30._4_4_,1);
      pcVar6 = (char *)FUN_140045f30((longlong)param_1,(int *)&local_30,pcVar6,ppuVar10);
      return pcVar6;
    }
    goto switchD_140041e97_caseD_54;
  case 'c':
    *param_1 = (longlong)(pcVar7 + 2);
    local_108 = &DAT_140064f12;
    local_100 = 4;
    pcVar6 = (char *)FUN_140045de0(param_1,&local_108);
    break;
  case 'd':
    pcVar8 = pcVar7 + 2;
    *param_1 = (longlong)pcVar8;
    if ((((0x10 < (ulonglong)((longlong)pcVar6 - (longlong)pcVar8)) &&
         ((byte)(pcVar7[2] - 0x30U) < 10 || (byte)(pcVar7[2] + 0x9fU) < 6)) &&
        ((byte)(pcVar7[3] - 0x30U) < 10 || (byte)(pcVar7[3] + 0x9fU) < 6)) &&
       ((((((byte)(pcVar7[4] - 0x30U) < 10 || (byte)(pcVar7[4] + 0x9fU) < 6 &&
           ((byte)(pcVar7[5] - 0x30U) < 10 || (byte)(pcVar7[5] + 0x9fU) < 6)) &&
          (((byte)(pcVar7[6] - 0x30U) < 10 || (byte)(pcVar7[6] + 0x9fU) < 6 &&
           ((iVar9 = (byte)pcVar7[7] - 0x30, bVar13 = 9 < (byte)iVar9,
            pcVar11 = (char *)(ulonglong)CONCAT31((int3)((uint)iVar9 >> 8),bVar13),
            !bVar13 || (byte)(pcVar7[7] + 0x9fU) < 6 &&
            ((byte)(pcVar7[8] - 0x30U) < 10 || (byte)(pcVar7[8] + 0x9fU) < 6)))))) &&
         ((byte)(pcVar7[9] - 0x30U) < 10 || (byte)(pcVar7[9] + 0x9fU) < 6)) &&
        ((((((byte)(pcVar7[10] - 0x30U) < 10 || (byte)(pcVar7[10] + 0x9fU) < 6 &&
            ((byte)(pcVar7[0xb] - 0x30U) < 10 || (byte)(pcVar7[0xb] + 0x9fU) < 6)) &&
           ((byte)(pcVar7[0xc] - 0x30U) < 10 || (byte)(pcVar7[0xc] + 0x9fU) < 6)) &&
          (((byte)(pcVar7[0xd] - 0x30U) < 10 || (byte)(pcVar7[0xd] + 0x9fU) < 6 &&
           ((byte)(pcVar7[0xe] - 0x30U) < 10 || (byte)(pcVar7[0xe] + 0x9fU) < 6)))) &&
         (((byte)(pcVar7[0xf] - 0x30U) < 10 || (byte)(pcVar7[0xf] + 0x9fU) < 6 &&
          (((byte)(pcVar7[0x10] - 0x30U) < 10 || (byte)(pcVar7[0x10] + 0x9fU) < 6 &&
           ((byte)(pcVar7[0x11] - 0x30U) < 10 || (byte)(pcVar7[0x11] + 0x9fU) < 6)))))))))) {
      pcVar2 = pcVar7 + 0x12;
      *param_1 = (longlong)pcVar2;
      if ((pcVar2 != pcVar6) && (*pcVar2 == 'E')) {
        pcVar7 = pcVar7 + 0x13;
        *param_1 = (longlong)pcVar7;
        plVar3 = (longlong *)param_1[0x266];
        lVar12 = plVar3[1];
        plVar4 = plVar3;
        if (lVar12 - 0xfd0U < 0xfffffffffffff010) {
          uVar5 = 0x1000;
          plVar4 = malloc(0x1000);
          if (plVar4 == (longlong *)0x0) {
LAB_1400428f9:
                    /* WARNING: Subroutine does not return */
            FUN_140005b00(uVar5,pcVar7,pcVar6,pcVar11);
          }
          *plVar4 = (longlong)plVar3;
          plVar4[1] = 0;
          param_1[0x266] = (longlong)plVar4;
          lVar12 = 0;
        }
        plVar4[1] = lVar12 + 0x20;
        *(undefined2 *)((longlong)plVar4 + lVar12 + 0x18) = 0x404f;
        *(byte *)((longlong)plVar4 + lVar12 + 0x1a) =
             *(byte *)((longlong)plVar4 + lVar12 + 0x1a) & 0xf0 | 5;
        *(undefined ***)((longlong)plVar4 + lVar12 + 0x10) = &PTR_FUN_1400651a8;
        *(char **)((longlong)plVar4 + lVar12 + 0x20) = pcVar8;
        *(undefined8 *)((longlong)plVar4 + lVar12 + 0x28) = 0x10;
        return (char *)((longlong)plVar4 + lVar12 + 0x10);
      }
    }
    goto switchD_140041e97_caseD_54;
  case 'e':
    pcVar8 = pcVar7 + 2;
    *param_1 = (longlong)pcVar8;
    if (0x14 < (ulonglong)((longlong)pcVar6 - (longlong)pcVar8)) {
      pcVar11 = pcVar7 + 0x16;
      lVar12 = 3;
      do {
        if (5 < (byte)(pcVar7[lVar12 + -1] + 0x9fU) && 9 < (byte)(pcVar7[lVar12 + -1] - 0x30U)) {
          return (char *)0x0;
        }
        if (9 < (byte)(pcVar7[lVar12] - 0x30U) && 5 < (byte)(pcVar7[lVar12] + 0x9fU)) {
          return (char *)0x0;
        }
        lVar12 = lVar12 + 2;
      } while (lVar12 != 0x17);
      *param_1 = (longlong)pcVar11;
      if ((pcVar11 != pcVar6) && (*pcVar11 == 'E')) {
        *param_1 = (longlong)(pcVar7 + 0x17);
        plVar3 = (longlong *)param_1[0x266];
        pcVar7 = (char *)plVar3[1];
        plVar4 = plVar3;
        if (pcVar7 + -0xfd0 < (char *)0xfffffffffffff010) {
          uVar5 = 0x1000;
          plVar4 = malloc(0x1000);
          if (plVar4 == (longlong *)0x0) goto LAB_1400428f9;
          *plVar4 = (longlong)plVar3;
          plVar4[1] = 0;
          param_1[0x266] = (longlong)plVar4;
          pcVar7 = (char *)0x0;
        }
        plVar4[1] = (longlong)(pcVar7 + 0x20);
        ((char *)((longlong)(plVar4 + 3) + (longlong)pcVar7))[0] = 'P';
        ((char *)((longlong)(plVar4 + 3) + (longlong)pcVar7))[1] = '@';
        pcVar7[(longlong)plVar4 + 0x1a] = pcVar7[(longlong)plVar4 + 0x1a] & 0xf0U | 5;
        *(undefined ***)((longlong)(plVar4 + 2) + (longlong)pcVar7) = &PTR_FUN_140065260;
        *(char **)((longlong)(plVar4 + 4) + (longlong)pcVar7) = pcVar8;
        pcVar6 = (char *)((longlong)(plVar4 + 5) + (longlong)pcVar7);
        pcVar6[0] = '\x14';
        pcVar6[1] = '\0';
        pcVar6[2] = '\0';
        pcVar6[3] = '\0';
        pcVar6[4] = '\0';
        pcVar6[5] = '\0';
        pcVar6[6] = '\0';
        pcVar6[7] = '\0';
        return (char *)((longlong)plVar4 + (longlong)pcVar7) + 0x10;
      }
    }
    goto switchD_140041e97_caseD_54;
  case 'f':
    pcVar8 = pcVar7 + 2;
    *param_1 = (longlong)pcVar8;
    if (((((8 < (ulonglong)((longlong)pcVar6 - (longlong)pcVar8)) &&
          ((byte)(pcVar7[2] - 0x30U) < 10 || (byte)(pcVar7[2] + 0x9fU) < 6)) &&
         ((byte)(pcVar7[3] - 0x30U) < 10 || (byte)(pcVar7[3] + 0x9fU) < 6)) &&
        ((((byte)(pcVar7[4] - 0x30U) < 10 || (byte)(pcVar7[4] + 0x9fU) < 6 &&
          ((byte)(pcVar7[5] - 0x30U) < 10 || (byte)(pcVar7[5] + 0x9fU) < 6)) &&
         (((byte)(pcVar7[6] - 0x30U) < 10 || (byte)(pcVar7[6] + 0x9fU) < 6 &&
          ((iVar9 = (byte)pcVar7[7] - 0x30, bVar13 = 9 < (byte)iVar9,
           pcVar11 = (char *)(ulonglong)CONCAT31((int3)((uint)iVar9 >> 8),bVar13),
           !bVar13 || (byte)(pcVar7[7] + 0x9fU) < 6 &&
           ((byte)(pcVar7[8] - 0x30U) < 10 || (byte)(pcVar7[8] + 0x9fU) < 6)))))))) &&
       ((byte)(pcVar7[9] - 0x30U) < 10 || (byte)(pcVar7[9] + 0x9fU) < 6)) {
      pcVar2 = pcVar7 + 10;
      *param_1 = (longlong)pcVar2;
      if ((pcVar2 != pcVar6) && (*pcVar2 == 'E')) {
        pcVar7 = pcVar7 + 0xb;
        *param_1 = (longlong)pcVar7;
        plVar3 = (longlong *)param_1[0x266];
        lVar12 = plVar3[1];
        plVar4 = plVar3;
        if (lVar12 - 0xfd0U < 0xfffffffffffff010) {
          uVar5 = 0x1000;
          plVar4 = malloc(0x1000);
          if (plVar4 == (longlong *)0x0) goto LAB_1400428f9;
          *plVar4 = (longlong)plVar3;
          plVar4[1] = 0;
          param_1[0x266] = (longlong)plVar4;
          lVar12 = 0;
        }
        plVar4[1] = lVar12 + 0x20;
        *(undefined2 *)((longlong)plVar4 + lVar12 + 0x18) = 0x404e;
        *(byte *)((longlong)plVar4 + lVar12 + 0x1a) =
             *(byte *)((longlong)plVar4 + lVar12 + 0x1a) & 0xf0 | 5;
        *(undefined ***)((longlong)plVar4 + lVar12 + 0x10) = &PTR_FUN_1400650f0;
        *(char **)((longlong)plVar4 + lVar12 + 0x20) = pcVar8;
        *(undefined8 *)((longlong)plVar4 + lVar12 + 0x28) = 8;
        return (char *)((longlong)plVar4 + lVar12 + 0x10);
      }
    }
switchD_140041e97_caseD_54:
    pcVar6 = (char *)0x0;
    break;
  case 'h':
    *param_1 = (longlong)(pcVar7 + 2);
    local_e8 = "unsigned char";
    local_e0 = 0xd;
    pcVar6 = (char *)FUN_140045de0(param_1,&local_e8);
    break;
  case 'i':
    *param_1 = (longlong)(pcVar7 + 2);
    local_b8 = &DAT_140064f46;
    local_b0 = 0;
    pcVar6 = (char *)FUN_140045de0(param_1,&local_b8);
    break;
  case 'j':
    *param_1 = (longlong)(pcVar7 + 2);
    local_a8 = &DAT_140064f47;
    local_a0 = 1;
    pcVar6 = (char *)FUN_140045de0(param_1,&local_a8);
    break;
  case 'l':
    *param_1 = (longlong)(pcVar7 + 2);
    local_98 = &DAT_140064f49;
    local_90 = 1;
    pcVar6 = (char *)FUN_140045de0(param_1,&local_98);
    break;
  case 'm':
    *param_1 = (longlong)(pcVar7 + 2);
    local_88 = &DAT_140064f4b;
    local_80 = 2;
    pcVar6 = (char *)FUN_140045de0(param_1,&local_88);
    break;
  case 'n':
    *param_1 = (longlong)(pcVar7 + 2);
    local_58 = "__int128";
    local_50 = 8;
    pcVar6 = (char *)FUN_140045de0(param_1,&local_58);
    break;
  case 'o':
    *param_1 = (longlong)(pcVar7 + 2);
    local_48 = "unsigned __int128";
    local_40 = 0x11;
    pcVar6 = (char *)FUN_140045de0(param_1,&local_48);
    break;
  case 's':
    *param_1 = (longlong)(pcVar7 + 2);
    local_d8 = "short";
    local_d0 = 5;
    pcVar6 = (char *)FUN_140045de0(param_1,&local_d8);
    break;
  case 't':
    *param_1 = (longlong)(pcVar7 + 2);
    local_c8 = "unsigned short";
    local_c0 = 0xe;
    pcVar6 = (char *)FUN_140045de0(param_1,&local_c8);
    break;
  case 'w':
    *param_1 = (longlong)(pcVar7 + 2);
    local_128 = "wchar_t";
    local_120 = 7;
    pcVar6 = (char *)FUN_140045de0(param_1,&local_128);
    break;
  case 'x':
    *param_1 = (longlong)(pcVar7 + 2);
    local_78 = &DAT_140064f4e;
    local_70 = 2;
    pcVar6 = (char *)FUN_140045de0(param_1,&local_78);
    break;
  case 'y':
    *param_1 = (longlong)(pcVar7 + 2);
    local_68 = &DAT_140064f51;
    local_60 = 3;
    pcVar6 = (char *)FUN_140045de0(param_1,&local_68);
  }
  return pcVar6;
}

