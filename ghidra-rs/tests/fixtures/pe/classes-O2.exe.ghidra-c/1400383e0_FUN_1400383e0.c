
/* WARNING: Type propagation algorithm not settling */

undefined1 **
FUN_1400383e0(longlong *param_1,undefined8 param_2,undefined8 param_3,undefined1 **param_4)

{
  undefined1 ********ppppppppuVar1;
  byte *pbVar2;
  longlong lVar3;
  byte bVar4;
  longlong *plVar5;
  uint uVar6;
  longlong *plVar7;
  undefined1 **ppuVar8;
  undefined8 *puVar9;
  undefined1 *******pppppppuVar10;
  longlong lVar11;
  undefined8 uVar12;
  byte *pbVar13;
  undefined1 ********ppppppppuVar14;
  undefined *puVar15;
  char *pcVar16;
  undefined1 **ppuVar17;
  ulonglong uVar18;
  undefined8 *puVar19;
  undefined1 ********ppppppppuVar20;
  undefined1 **ppuVar21;
  undefined1 **ppuVar22;
  undefined *local_60;
  undefined8 local_58;
  undefined1 **local_50;
  undefined1 local_41;
  undefined1 ********local_40;
  undefined1 **local_38;
  undefined1 *******local_30;
  
  local_50 = (undefined1 **)0x0;
  pbVar13 = (byte *)*param_1;
  ppppppppuVar20 = (undefined1 ********)param_1[1];
  ppppppppuVar14 = (undefined1 ********)((longlong)ppppppppuVar20 - (longlong)pbVar13);
  if (ppppppppuVar14 == (undefined1 ********)0x0) {
switchD_14003842c_caseD_42:
    ppuVar8 = FUN_14004c5e0(param_1,ppppppppuVar14,ppppppppuVar20,param_4);
    goto LAB_140038f13;
  }
  bVar4 = *pbVar13;
  param_4 = (undefined1 **)(ulonglong)bVar4;
  switch(bVar4) {
  case 0x41:
    ppppppppuVar1 = (undefined1 ********)(pbVar13 + 1);
    *param_1 = (longlong)ppppppppuVar1;
    local_30 = (undefined1 *******)0x0;
    if (ppppppppuVar20 == ppppppppuVar1) {
LAB_14003952f:
      pppppppuVar10 = (undefined1 *******)FUN_14003d870(param_1);
      if (((pppppppuVar10 == (undefined1 *******)0x0) ||
          (pcVar16 = (char *)*param_1, pcVar16 == (char *)param_1[1])) || (*pcVar16 != '_'))
      goto LAB_14003957b;
      *param_1 = (longlong)(pcVar16 + 1);
      local_30 = pppppppuVar10;
    }
    else {
      ppppppppuVar14 = (undefined1 ********)(ulonglong)((int)(char)*(byte *)ppppppppuVar1 - 0x30U);
      if ((int)(char)*(byte *)ppppppppuVar1 - 0x30U < 10) {
        ppppppppuVar14 = (undefined1 ********)&local_40;
        ppppppppuVar20 = (undefined1 ********)0x0;
        FUN_140038290(ppppppppuVar14,param_1,0);
        local_30 = (undefined1 *******)
                   FUN_14003d440((longlong)param_1,ppppppppuVar14,ppppppppuVar20,param_4);
        pcVar16 = (char *)*param_1;
        if ((pcVar16 == (char *)param_1[1]) || (*pcVar16 != '_')) goto LAB_14003957b;
        *param_1 = (longlong)(pcVar16 + 1);
      }
      else {
        if (*(byte *)ppppppppuVar1 != 0x5f) goto LAB_14003952f;
        *param_1 = (longlong)(pbVar13 + 2);
      }
    }
    local_40 = (undefined1 ********)FUN_1400383e0(param_1,ppppppppuVar14,ppppppppuVar20,param_4);
    if (local_40 == (undefined1 ********)0x0) goto LAB_14003957b;
    ppuVar8 = (undefined1 **)FUN_14004ddc0((longlong)param_1,&local_40,&local_30,param_4);
    goto LAB_140038f13;
  default:
    goto switchD_14003842c_caseD_42;
  case 0x43:
    *param_1 = (longlong)(pbVar13 + 1);
    local_40 = (undefined1 ********)FUN_1400383e0(param_1,ppppppppuVar14,ppppppppuVar20,param_4);
    if (local_40 == (undefined1 ********)0x0) goto switchD_14003977e_default;
    ppuVar8 = (undefined1 **)FUN_14004c890((longlong)param_1,&local_40,ppppppppuVar20,param_4);
    goto LAB_140038f1c;
  case 0x44:
    if (ppppppppuVar14 < (undefined1 ********)0x2) goto switchD_14003977e_default;
    bVar4 = pbVar13[1];
    param_4 = (undefined1 **)(ulonglong)bVar4;
    ppuVar8 = (undefined1 **)0x0;
    switch(bVar4) {
    case 0x41:
      if (ppppppppuVar14 != (undefined1 ********)0x2) {
        bVar4 = pbVar13[2];
        *param_1 = (longlong)(pbVar13 + 3);
        switch(bVar4) {
        case 0x69:
          pcVar16 = "_Accum";
LAB_14003997a:
          ppuVar8 = (undefined1 **)
                    FUN_14004bb70((longlong)param_1,(longlong)pcVar16,ppppppppuVar20,param_4);
          return ppuVar8;
        case 0x6a:
          pcVar16 = "unsigned _Accum";
          break;
        default:
          return (undefined1 **)0x0;
        case 0x6c:
          pcVar16 = "long _Accum";
LAB_140039a04:
          ppuVar8 = (undefined1 **)
                    FUN_14004b7b0((longlong)param_1,(longlong)pcVar16,ppppppppuVar20,param_4);
          return ppuVar8;
        case 0x6d:
          pcVar16 = "unsigned long _Accum";
LAB_140039a42:
          ppuVar8 = (undefined1 **)
                    FUN_14004be50((longlong)param_1,(longlong)pcVar16,ppppppppuVar20,param_4);
          return ppuVar8;
        case 0x73:
          pcVar16 = "short _Accum";
LAB_140039a5b:
          ppuVar8 = (undefined1 **)
                    FUN_14004b870((longlong)param_1,(longlong)pcVar16,ppppppppuVar20,param_4);
          return ppuVar8;
        case 0x74:
          pcVar16 = "unsigned short _Accum";
LAB_140039a1d:
          ppuVar8 = (undefined1 **)
                    FUN_14003bce0((longlong)param_1,(longlong)pcVar16,ppppppppuVar20,param_4);
          return ppuVar8;
        }
LAB_140039833:
        ppuVar8 = (undefined1 **)
                  FUN_1400454c0((longlong)param_1,(longlong)pcVar16,ppppppppuVar20,param_4);
        return ppuVar8;
      }
      goto LAB_1400398af;
    case 0x42:
    case 0x55:
      local_41 = bVar4 == 0x42;
      ppppppppuVar14 = (undefined1 ********)(pbVar13 + 2);
      *param_1 = (longlong)ppppppppuVar14;
      if ((ppppppppuVar20 == ppppppppuVar14) || (9 < (int)(char)*(byte *)ppppppppuVar14 - 0x30U)) {
        local_30 = (undefined1 *******)FUN_14003d870(param_1);
        if (local_30 == (undefined1 *******)0x0) break;
      }
      else {
        uVar12 = 0;
        FUN_140038290(&local_40,param_1,0);
        local_30 = (undefined1 *******)FUN_14003d440((longlong)param_1,&local_40,uVar12,param_4);
      }
      pcVar16 = (char *)*param_1;
      if ((pcVar16 != (char *)param_1[1]) && (*pcVar16 == '_')) {
        *param_1 = (longlong)(pcVar16 + 1);
        ppuVar8 = (undefined1 **)FUN_14004c150((longlong)param_1,&local_30,&local_41,param_4);
        goto LAB_140038f1c;
      }
      break;
    default:
      goto switchD_140038fe7_caseD_43;
    case 0x46:
      *param_1 = (longlong)(pbVar13 + 2);
      local_60 = &DAT_1400646d0;
      local_58 = 3;
      uVar12 = FUN_1400377c0(param_1,(longlong *)&local_60);
      if ((char)uVar12 != '\0') {
        pcVar16 = "std::bfloat16_t";
        goto LAB_140039833;
      }
      uVar12 = 0;
      FUN_140038290(&local_40,param_1,0);
      local_40 = (undefined1 ********)FUN_14003d440((longlong)param_1,&local_40,uVar12,param_4);
      pcVar16 = (char *)*param_1;
      if ((pcVar16 != (char *)param_1[1]) && (*pcVar16 == '_')) {
        *param_1 = (longlong)(pcVar16 + 1);
        ppuVar8 = (undefined1 **)FUN_14004bdb0((longlong)param_1,&local_40,uVar12,param_4);
        return ppuVar8;
      }
      break;
    case 0x4b:
    case 0x6b:
      local_40 = (undefined1 ********)0x1400648bb;
      if (bVar4 == 0x6b) {
        local_40 = (undefined1 ********)0x1400648b5;
      }
      local_38 = (undefined1 **)0xf;
      if (bVar4 == 0x6b) {
        local_38 = (undefined1 **)0x5;
      }
      *param_1 = (longlong)(pbVar13 + 2);
      local_30 = (undefined1 *******)FUN_140039d10(param_1,(undefined1 *)0x0,local_38,param_4);
      if (local_30 == (undefined1 *******)0x0) {
        return (undefined1 **)0x0;
      }
      ppuVar8 = (undefined1 **)FUN_14004c210((longlong)param_1,&local_30,&local_40,param_4);
      return ppuVar8;
    case 0x4f:
    case 0x6f:
    case 0x77:
    case 0x78:
      goto switchD_14003842c_caseD_46;
    case 0x52:
      if (ppppppppuVar14 != (undefined1 ********)0x2) {
        bVar4 = pbVar13[2];
        *param_1 = (longlong)(pbVar13 + 3);
        switch(bVar4) {
        case 0x69:
          pcVar16 = "_Fract";
          goto LAB_14003997a;
        case 0x6a:
          pcVar16 = "unsigned _Fract";
          break;
        default:
          return (undefined1 **)0x0;
        case 0x6c:
          pcVar16 = "long _Fract";
          goto LAB_140039a04;
        case 0x6d:
          pcVar16 = "unsigned long _Fract";
          goto LAB_140039a42;
        case 0x73:
          pcVar16 = "short _Fract";
          goto LAB_140039a5b;
        case 0x74:
          pcVar16 = "unsigned short _Fract";
          goto LAB_140039a1d;
        }
        goto LAB_140039833;
      }
LAB_1400398af:
      pbVar13 = pbVar13 + 3;
LAB_1400398b3:
      *param_1 = (longlong)pbVar13;
      break;
    case 0x53:
      pbVar2 = pbVar13 + 2;
      *param_1 = (longlong)pbVar2;
      ppppppppuVar20 = (undefined1 ********)((longlong)ppppppppuVar20 - (longlong)pbVar2);
      if (ppppppppuVar20 == (undefined1 ********)0x0) break;
      if (ppppppppuVar20 < (undefined1 ********)0x2) {
        return (undefined1 **)0x0;
      }
      if (*pbVar2 != 0x44) {
        return (undefined1 **)0x0;
      }
      if (pbVar13[3] != 0x52) {
        if (pbVar13[3] == 0x41) {
          if (ppppppppuVar20 < (undefined1 ********)0x3) goto LAB_1400399c4;
          bVar4 = pbVar13[4];
          *param_1 = (longlong)(pbVar13 + 5);
          ppuVar8 = (undefined1 **)0x0;
          switch(bVar4) {
          case 0x69:
            pcVar16 = "_Sat _Accum";
            goto LAB_140039a04;
          case 0x6a:
            pcVar16 = "_Sat unsigned _Accum";
            goto LAB_140039a42;
          case 0x6b:
          case 0x6e:
          case 0x6f:
          case 0x70:
          case 0x71:
          case 0x72:
            goto switchD_140038fe7_caseD_43;
          case 0x6c:
            pcVar16 = "_Sat long _Accum";
            goto LAB_140039a86;
          case 0x6d:
            pcVar16 = "_Sat unsigned long _Accum";
            goto LAB_140039adf;
          case 0x73:
            pcVar16 = "_Sat short _Accum";
            goto LAB_140039af8;
          case 0x74:
            pcVar16 = "_Sat unsigned short _Accum";
            goto LAB_140039a9f;
          }
        }
        break;
      }
      if ((undefined1 ********)0x2 < ppppppppuVar20) {
        bVar4 = pbVar13[4];
        *param_1 = (longlong)(pbVar13 + 5);
        ppuVar8 = (undefined1 **)0x0;
        switch(bVar4) {
        case 0x69:
          pcVar16 = "_Sat _Fract";
          goto LAB_140039a04;
        case 0x6a:
          pcVar16 = "_Sat unsigned _Fract";
          goto LAB_140039a42;
        case 0x6b:
        case 0x6e:
        case 0x6f:
        case 0x70:
        case 0x71:
        case 0x72:
          goto switchD_140038fe7_caseD_43;
        case 0x6c:
          pcVar16 = "_Sat long _Fract";
LAB_140039a86:
          ppuVar8 = (undefined1 **)
                    FUN_14004bfd0((longlong)param_1,(longlong)pcVar16,ppppppppuVar20,param_4);
          return ppuVar8;
        case 0x6d:
          pcVar16 = "_Sat unsigned long _Fract";
LAB_140039adf:
          ppuVar8 = (undefined1 **)
                    FUN_14004c090((longlong)param_1,(longlong)pcVar16,ppppppppuVar20,param_4);
          return ppuVar8;
        case 0x73:
          pcVar16 = "_Sat short _Fract";
LAB_140039af8:
          ppuVar8 = (undefined1 **)
                    FUN_14004bab0((longlong)param_1,(longlong)pcVar16,ppppppppuVar20,param_4);
          return ppuVar8;
        case 0x74:
          pcVar16 = "_Sat unsigned short _Fract";
LAB_140039a9f:
          ppuVar8 = (undefined1 **)
                    FUN_14004bf10((longlong)param_1,(longlong)pcVar16,ppppppppuVar20,param_4);
          return ppuVar8;
        }
        break;
      }
LAB_1400399c4:
      pbVar13 = pbVar13 + 5;
      goto LAB_1400398b3;
    case 0x54:
    case 0x74:
      ppuVar8 = (undefined1 **)FUN_14003cb10(param_1,ppppppppuVar14,ppppppppuVar20,param_4);
      goto LAB_140038f13;
    case 0x61:
      *param_1 = (longlong)(pbVar13 + 2);
      puVar15 = &DAT_140060f23;
      goto LAB_140039853;
    case 99:
      *param_1 = (longlong)(pbVar13 + 2);
      pcVar16 = "decltype(auto)";
      goto LAB_140039873;
    case 100:
      *param_1 = (longlong)(pbVar13 + 2);
      pcVar16 = "decimal64";
      goto LAB_1400398d1;
    case 0x65:
      *param_1 = (longlong)(pbVar13 + 2);
      ppuVar8 = (undefined1 **)FUN_14004bc30((longlong)param_1,0x1400646b6,ppppppppuVar20,param_4);
      return ppuVar8;
    case 0x66:
      *param_1 = (longlong)(pbVar13 + 2);
      pcVar16 = "decimal32";
LAB_1400398d1:
      ppuVar8 = (undefined1 **)
                FUN_14004b930((longlong)param_1,(longlong)pcVar16,ppppppppuVar20,param_4);
      return ppuVar8;
    case 0x68:
      *param_1 = (longlong)(pbVar13 + 2);
      puVar15 = &DAT_1400646cb;
LAB_140039853:
      ppuVar8 = (undefined1 **)
                FUN_14003d5a0((longlong)param_1,(longlong)puVar15,ppppppppuVar20,param_4);
      return ppuVar8;
    case 0x69:
      *param_1 = (longlong)(pbVar13 + 2);
      pcVar16 = "char32_t";
      goto LAB_1400398f1;
    case 0x6e:
      *param_1 = (longlong)(pbVar13 + 2);
      pcVar16 = "std::nullptr_t";
LAB_140039873:
      ppuVar8 = (undefined1 **)
                FUN_140049fb0((longlong)param_1,(longlong)pcVar16,ppppppppuVar20,param_4);
      return ppuVar8;
    case 0x70:
      *param_1 = (longlong)(pbVar13 + 2);
      local_40 = (undefined1 ********)FUN_1400383e0(param_1,ppppppppuVar14,ppppppppuVar20,param_4);
      if (local_40 != (undefined1 ********)0x0) {
        ppuVar8 = (undefined1 **)FUN_140041080((longlong)param_1,&local_40,ppppppppuVar20,param_4);
        goto LAB_140038f1c;
      }
      break;
    case 0x73:
      *param_1 = (longlong)(pbVar13 + 2);
      pcVar16 = "char16_t";
LAB_1400398f1:
      ppuVar8 = (undefined1 **)
                FUN_14004b9f0((longlong)param_1,(longlong)pcVar16,ppppppppuVar20,param_4);
      return ppuVar8;
    case 0x75:
      *param_1 = (longlong)(pbVar13 + 2);
      ppuVar8 = (undefined1 **)FUN_140043620((longlong)param_1,0x14006489e,ppppppppuVar20,param_4);
      return ppuVar8;
    case 0x76:
      ppuVar8 = (undefined1 **)
                FUN_14004c2d0(param_1,ppppppppuVar14,(ulonglong)ppppppppuVar20,param_4);
      goto LAB_140038f13;
    }
    goto switchD_14003977e_default;
  case 0x46:
switchD_14003842c_caseD_46:
    ppuVar8 = (undefined1 **)FUN_14004ae00(param_1,ppppppppuVar14,(longlong)ppppppppuVar20,param_4);
    goto LAB_140038f13;
  case 0x47:
    *param_1 = (longlong)(pbVar13 + 1);
    local_40 = (undefined1 ********)FUN_1400383e0(param_1,ppppppppuVar14,ppppppppuVar20,param_4);
    if (local_40 != (undefined1 ********)0x0) {
      ppuVar8 = (undefined1 **)FUN_14004c950((longlong)param_1,&local_40,ppppppppuVar20,param_4);
      goto LAB_140038f1c;
    }
    goto switchD_14003977e_default;
  case 0x4b:
  case 0x56:
  case 0x72:
    ppppppppuVar20 = (undefined1 ********)(ulonglong)(bVar4 == 0x72);
    if ((ppppppppuVar20 < ppppppppuVar14) && (pbVar13[(longlong)ppppppppuVar20] == 0x56)) {
      ppppppppuVar20 = (undefined1 ********)(ulonglong)((bVar4 == 0x72) + 1);
    }
    uVar6 = (uint)ppppppppuVar20;
    if (ppppppppuVar20 < ppppppppuVar14) {
      param_4 = (undefined1 **)(ulonglong)(pbVar13[(longlong)ppppppppuVar20] == 0x4b);
      uVar6 = uVar6 + (pbVar13[(longlong)ppppppppuVar20] == 0x4b);
      ppppppppuVar20 = (undefined1 ********)(ulonglong)uVar6;
    }
    if (ppppppppuVar20 < ppppppppuVar14) {
      bVar4 = pbVar13[(longlong)ppppppppuVar20];
      ppppppppuVar20 = (undefined1 ********)(ulonglong)bVar4;
      if ((bVar4 == 0x46) ||
         ((((bVar4 == 0x44 && ((undefined1 ********)((ulonglong)uVar6 + 1) < ppppppppuVar14)) &&
           (pbVar13[(longlong)((ulonglong)uVar6 + 1)] - 0x4f < 0x2a)) &&
          ((0x30100000001U >> ((ulonglong)(pbVar13[(longlong)((ulonglong)uVar6 + 1)] - 0x4f) & 0x3f)
           & 1) != 0)))) goto switchD_14003842c_caseD_46;
    }
  case 0x55:
    ppuVar8 = (undefined1 **)
              FUN_14004b3a0(param_1,ppppppppuVar14,(longlong *)ppppppppuVar20,(longlong *)param_4);
LAB_140038f13:
    if (ppuVar8 != (undefined1 **)0x0) {
LAB_140038f1c:
      puVar19 = (undefined8 *)param_1[0x26];
      if (puVar19 == (undefined8 *)param_1[0x27]) {
        plVar5 = (longlong *)param_1[0x25];
        uVar18 = (longlong)puVar19 - (longlong)plVar5;
        if (plVar5 == param_1 + 0x28) {
          puVar9 = malloc(uVar18 * 2);
          if (puVar9 == (undefined8 *)0x0) goto LAB_140039b0f;
          FUN_14000ff70(puVar9,plVar5,uVar18);
          param_1[0x25] = (longlong)puVar9;
        }
        else {
          puVar9 = realloc(plVar5,uVar18 * 2);
          param_1[0x25] = (longlong)puVar9;
          if (puVar9 == (undefined8 *)0x0) {
LAB_140039b0f:
                    /* WARNING: Subroutine does not return */
            abort();
          }
        }
        puVar19 = (undefined8 *)((longlong)puVar9 + uVar18);
        param_1[0x27] = (longlong)(puVar9 + ((longlong)uVar18 >> 2));
      }
      param_1[0x26] = (longlong)(puVar19 + 1);
      *puVar19 = ppuVar8;
      return ppuVar8;
    }
    goto switchD_14003977e_default;
  case 0x4d:
    *param_1 = (longlong)(pbVar13 + 1);
    local_40 = (undefined1 ********)FUN_1400383e0(param_1,ppppppppuVar14,ppppppppuVar20,param_4);
    if ((local_40 != (undefined1 ********)0x0) &&
       (local_30 = (undefined1 *******)FUN_1400383e0(param_1,ppppppppuVar14,ppppppppuVar20,param_4),
       local_30 != (undefined1 *******)0x0)) {
      ppuVar8 = (undefined1 **)
                FUN_14004e810((longlong)param_1,&local_40,(longlong *)&local_30,param_4);
      goto LAB_140038f13;
    }
LAB_14003957b:
    ppuVar8 = (undefined1 **)0x0;
    goto LAB_140038f13;
  case 0x4f:
    *param_1 = (longlong)(pbVar13 + 1);
    local_40 = (undefined1 ********)FUN_1400383e0(param_1,ppppppppuVar14,ppppppppuVar20,param_4);
    if (local_40 != (undefined1 ********)0x0) {
      local_30 = (undefined1 *******)CONCAT44(local_30._4_4_,1);
LAB_140039290:
      ppuVar8 = (undefined1 **)
                FUN_14004c7c0((longlong)param_1,(longlong *)&local_40,(undefined4 *)&local_30,
                              param_4);
      goto LAB_140038f1c;
    }
    goto switchD_14003977e_default;
  case 0x50:
    *param_1 = (longlong)(pbVar13 + 1);
    local_40 = (undefined1 ********)FUN_1400383e0(param_1,ppppppppuVar14,ppppppppuVar20,param_4);
    if (local_40 != (undefined1 ********)0x0) {
      ppuVar8 = (undefined1 **)
                FUN_14004c710((longlong)param_1,(longlong *)&local_40,ppppppppuVar20,param_4);
      goto LAB_140038f1c;
    }
    goto switchD_14003977e_default;
  case 0x52:
    *param_1 = (longlong)(pbVar13 + 1);
    local_40 = (undefined1 ********)FUN_1400383e0(param_1,ppppppppuVar14,ppppppppuVar20,param_4);
    if (local_40 != (undefined1 ********)0x0) {
      local_30 = (undefined1 *******)((ulonglong)local_30 & 0xffffffff00000000);
      goto LAB_140039290;
    }
    goto switchD_14003977e_default;
  case 0x53:
    if (((undefined1 ********)0x1 < ppppppppuVar14) && (pbVar13[1] == 0x74))
    goto switchD_14003842c_caseD_42;
    local_30 = (undefined1 *******)((ulonglong)local_30 & 0xffffffffffffff00);
    ppppppppuVar20 = &local_30;
    ppuVar8 = FUN_14003bff0(param_1,(undefined1 *)0x0,(undefined1 *)ppppppppuVar20);
    if (ppuVar8 != (undefined1 **)0x0) {
      local_50 = ppuVar8;
      if (((char *)param_1[1] == (char *)*param_1) || (*(char *)*param_1 != 'I')) {
        if ((char)local_30 != '\0') {
          return ppuVar8;
        }
      }
      else {
        if (((char)local_30 != '\0') && ((char)param_1[0x61] == '\0')) {
          return ppuVar8;
        }
        if ((char)local_30 == '\0') goto LAB_1400394e5;
LAB_1400394f5:
        local_40 = (undefined1 ********)
                   FUN_14003c150(param_1,(longlong *)0x0,(longlong *)ppppppppuVar20,
                                 (longlong *)param_4);
        if (local_40 == (undefined1 ********)0x0) goto switchD_14003977e_default;
        ppuVar8 = (undefined1 **)FUN_14003c690((longlong)param_1,&local_50,&local_40,param_4);
      }
      goto LAB_140038f1c;
    }
    goto switchD_14003977e_default;
  case 0x54:
    if ((((undefined1 ********)0x1 < ppppppppuVar14) && (pbVar13[1] - 0x65 < 0x11)) &&
       ((0x14001U >> (pbVar13[1] - 0x65 & 0x1f) & 1) != 0)) goto switchD_14003842c_caseD_42;
    ppuVar8 = (undefined1 **)
              FUN_14003c740(param_1,ppppppppuVar14,(char *)ppppppppuVar20,(char *)param_4);
    if (ppuVar8 != (undefined1 **)0x0) {
      local_50 = ppuVar8;
      if ((((char)param_1[0x61] == '\x01') && ((char *)param_1[1] != (char *)*param_1)) &&
         (*(char *)*param_1 == 'I')) {
LAB_1400394e5:
        FUN_14003a7c0(param_1 + 0x25,&local_50);
        goto LAB_1400394f5;
      }
      goto LAB_140038f1c;
    }
    goto switchD_14003977e_default;
  case 0x61:
    *param_1 = (longlong)(pbVar13 + 1);
    plVar5 = (longlong *)param_1[0x266];
    lVar11 = plVar5[1];
    plVar7 = plVar5;
    if (lVar11 - 0xfd0U < 0xfffffffffffff010) {
      uVar12 = 0x1000;
      plVar7 = malloc(0x1000);
      if (plVar7 == (longlong *)0x0) {
LAB_140039b0a:
                    /* WARNING: Subroutine does not return */
        FUN_1400030f0(uVar12,ppppppppuVar14,ppppppppuVar20,param_4);
      }
      *plVar7 = (longlong)plVar5;
      plVar7[1] = 0;
      param_1[0x266] = (longlong)plVar7;
      lVar11 = 0;
    }
    plVar7[1] = lVar11 + 0x20;
    lVar3 = (longlong)plVar7 + lVar11;
    *(undefined2 *)((longlong)plVar7 + lVar11 + 0x18) = 0x4008;
    *(byte *)((longlong)plVar7 + lVar11 + 0x1a) =
         *(byte *)((longlong)plVar7 + lVar11 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar7 + lVar11 + 0x10) = &PTR_FUN_140060de0;
    pcVar16 = "signed char";
    goto LAB_1400393ed;
  case 0x62:
    *param_1 = (longlong)(pbVar13 + 1);
    plVar5 = (longlong *)param_1[0x266];
    lVar11 = plVar5[1];
    plVar7 = plVar5;
    if (lVar11 - 0xfd0U < 0xfffffffffffff010) {
      uVar12 = 0x1000;
      plVar7 = malloc(0x1000);
      if (plVar7 == (longlong *)0x0) goto LAB_140039b0a;
      *plVar7 = (longlong)plVar5;
      plVar7[1] = 0;
      param_1[0x266] = (longlong)plVar7;
      lVar11 = 0;
    }
    plVar7[1] = lVar11 + 0x20;
    ppuVar8 = (undefined1 **)((longlong)plVar7 + lVar11 + 0x10);
    *(undefined2 *)((longlong)plVar7 + lVar11 + 0x18) = 0x4008;
    *(byte *)((longlong)plVar7 + lVar11 + 0x1a) =
         *(byte *)((longlong)plVar7 + lVar11 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar7 + lVar11 + 0x10) = &PTR_FUN_140060de0;
    puVar15 = &DAT_140064642;
    goto LAB_140039484;
  case 99:
    *param_1 = (longlong)(pbVar13 + 1);
    plVar5 = (longlong *)param_1[0x266];
    lVar11 = plVar5[1];
    plVar7 = plVar5;
    if (lVar11 - 0xfd0U < 0xfffffffffffff010) {
      uVar12 = 0x1000;
      plVar7 = malloc(0x1000);
      if (plVar7 == (longlong *)0x0) goto LAB_140039b0a;
      *plVar7 = (longlong)plVar5;
      plVar7[1] = 0;
      param_1[0x266] = (longlong)plVar7;
      lVar11 = 0;
    }
    plVar7[1] = lVar11 + 0x20;
    ppuVar8 = (undefined1 **)((longlong)plVar7 + lVar11 + 0x10);
    *(undefined2 *)((longlong)plVar7 + lVar11 + 0x18) = 0x4008;
    *(byte *)((longlong)plVar7 + lVar11 + 0x1a) =
         *(byte *)((longlong)plVar7 + lVar11 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar7 + lVar11 + 0x10) = &PTR_FUN_140060de0;
    puVar15 = &DAT_140061eb2;
    goto LAB_140039484;
  case 100:
    *param_1 = (longlong)(pbVar13 + 1);
    plVar5 = (longlong *)param_1[0x266];
    lVar11 = plVar5[1];
    plVar7 = plVar5;
    if (lVar11 - 0xfd0U < 0xfffffffffffff010) {
      uVar12 = 0x1000;
      plVar7 = malloc(0x1000);
      if (plVar7 == (longlong *)0x0) goto LAB_140039b0a;
      *plVar7 = (longlong)plVar5;
      plVar7[1] = 0;
      param_1[0x266] = (longlong)plVar7;
      lVar11 = 0;
    }
    plVar7[1] = lVar11 + 0x20;
    ppuVar8 = (undefined1 **)((longlong)plVar7 + lVar11 + 0x10);
    *(undefined2 *)((longlong)plVar7 + lVar11 + 0x18) = 0x4008;
    *(byte *)((longlong)plVar7 + lVar11 + 0x1a) =
         *(byte *)((longlong)plVar7 + lVar11 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar7 + lVar11 + 0x10) = &PTR_FUN_140060de0;
    *(char **)((longlong)plVar7 + lVar11 + 0x20) = "double";
    *(undefined8 *)((longlong)plVar7 + lVar11 + 0x28) = 6;
    break;
  case 0x65:
    *param_1 = (longlong)(pbVar13 + 1);
    plVar5 = (longlong *)param_1[0x266];
    lVar11 = plVar5[1];
    plVar7 = plVar5;
    if (lVar11 - 0xfd0U < 0xfffffffffffff010) {
      uVar12 = 0x1000;
      plVar7 = malloc(0x1000);
      if (plVar7 == (longlong *)0x0) goto LAB_140039b0a;
      *plVar7 = (longlong)plVar5;
      plVar7[1] = 0;
      param_1[0x266] = (longlong)plVar7;
      lVar11 = 0;
    }
    plVar7[1] = lVar11 + 0x20;
    lVar3 = (longlong)plVar7 + lVar11;
    *(undefined2 *)((longlong)plVar7 + lVar11 + 0x18) = 0x4008;
    *(byte *)((longlong)plVar7 + lVar11 + 0x1a) =
         *(byte *)((longlong)plVar7 + lVar11 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar7 + lVar11 + 0x10) = &PTR_FUN_140060de0;
    pcVar16 = "long double";
LAB_1400393ed:
    ppuVar8 = (undefined1 **)(lVar3 + 0x10);
    *(char **)((longlong)plVar7 + lVar11 + 0x20) = pcVar16;
    *(undefined8 *)((longlong)plVar7 + lVar11 + 0x28) = 0xb;
    break;
  case 0x66:
    *param_1 = (longlong)(pbVar13 + 1);
    plVar5 = (longlong *)param_1[0x266];
    lVar11 = plVar5[1];
    plVar7 = plVar5;
    if (lVar11 - 0xfd0U < 0xfffffffffffff010) {
      uVar12 = 0x1000;
      plVar7 = malloc(0x1000);
      if (plVar7 == (longlong *)0x0) goto LAB_140039b0a;
      *plVar7 = (longlong)plVar5;
      plVar7[1] = 0;
      param_1[0x266] = (longlong)plVar7;
      lVar11 = 0;
    }
    plVar7[1] = lVar11 + 0x20;
    lVar3 = (longlong)plVar7 + lVar11;
    *(undefined2 *)((longlong)plVar7 + lVar11 + 0x18) = 0x4008;
    *(byte *)((longlong)plVar7 + lVar11 + 0x1a) =
         *(byte *)((longlong)plVar7 + lVar11 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar7 + lVar11 + 0x10) = &PTR_FUN_140060de0;
    pcVar16 = "float";
    goto LAB_140038e01;
  case 0x67:
    *param_1 = (longlong)(pbVar13 + 1);
    plVar5 = (longlong *)param_1[0x266];
    lVar11 = plVar5[1];
    plVar7 = plVar5;
    if (lVar11 - 0xfd0U < 0xfffffffffffff010) {
      uVar12 = 0x1000;
      plVar7 = malloc(0x1000);
      if (plVar7 == (longlong *)0x0) goto LAB_140039b0a;
      *plVar7 = (longlong)plVar5;
      plVar7[1] = 0;
      param_1[0x266] = (longlong)plVar7;
      lVar11 = 0;
    }
    plVar7[1] = lVar11 + 0x20;
    ppuVar8 = (undefined1 **)((longlong)plVar7 + lVar11 + 0x10);
    *(undefined2 *)((longlong)plVar7 + lVar11 + 0x18) = 0x4008;
    *(byte *)((longlong)plVar7 + lVar11 + 0x1a) =
         *(byte *)((longlong)plVar7 + lVar11 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar7 + lVar11 + 0x10) = &PTR_FUN_140060de0;
    *(char **)((longlong)plVar7 + lVar11 + 0x20) = "__float128";
    *(undefined8 *)((longlong)plVar7 + lVar11 + 0x28) = 10;
    break;
  case 0x68:
    *param_1 = (longlong)(pbVar13 + 1);
    plVar5 = (longlong *)param_1[0x266];
    lVar11 = plVar5[1];
    plVar7 = plVar5;
    if (lVar11 - 0xfd0U < 0xfffffffffffff010) {
      uVar12 = 0x1000;
      plVar7 = malloc(0x1000);
      if (plVar7 == (longlong *)0x0) goto LAB_140039b0a;
      *plVar7 = (longlong)plVar5;
      plVar7[1] = 0;
      param_1[0x266] = (longlong)plVar7;
      lVar11 = 0;
    }
    plVar7[1] = lVar11 + 0x20;
    lVar3 = (longlong)plVar7 + lVar11;
    *(undefined2 *)((longlong)plVar7 + lVar11 + 0x18) = 0x4008;
    *(byte *)((longlong)plVar7 + lVar11 + 0x1a) =
         *(byte *)((longlong)plVar7 + lVar11 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar7 + lVar11 + 0x10) = &PTR_FUN_140060de0;
    pcVar16 = "unsigned char";
    goto LAB_14003907b;
  case 0x69:
    *param_1 = (longlong)(pbVar13 + 1);
    plVar5 = (longlong *)param_1[0x266];
    lVar11 = plVar5[1];
    plVar7 = plVar5;
    if (lVar11 - 0xfd0U < 0xfffffffffffff010) {
      uVar12 = 0x1000;
      plVar7 = malloc(0x1000);
      if (plVar7 == (longlong *)0x0) goto LAB_140039b0a;
      *plVar7 = (longlong)plVar5;
      plVar7[1] = 0;
      param_1[0x266] = (longlong)plVar7;
      lVar11 = 0;
    }
    plVar7[1] = lVar11 + 0x20;
    lVar3 = (longlong)plVar7 + lVar11;
    *(undefined2 *)((longlong)plVar7 + lVar11 + 0x18) = 0x4008;
    *(byte *)((longlong)plVar7 + lVar11 + 0x1a) =
         *(byte *)((longlong)plVar7 + lVar11 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar7 + lVar11 + 0x10) = &PTR_FUN_140060de0;
    puVar15 = &DAT_140064647;
    goto LAB_140038cca;
  case 0x6a:
    *param_1 = (longlong)(pbVar13 + 1);
    plVar5 = (longlong *)param_1[0x266];
    lVar11 = plVar5[1];
    plVar7 = plVar5;
    if (lVar11 - 0xfd0U < 0xfffffffffffff010) {
      uVar12 = 0x1000;
      plVar7 = malloc(0x1000);
      if (plVar7 == (longlong *)0x0) goto LAB_140039b0a;
      *plVar7 = (longlong)plVar5;
      plVar7[1] = 0;
      param_1[0x266] = (longlong)plVar7;
      lVar11 = 0;
    }
    plVar7[1] = lVar11 + 0x20;
    ppuVar8 = (undefined1 **)((longlong)plVar7 + lVar11 + 0x10);
    *(undefined2 *)((longlong)plVar7 + lVar11 + 0x18) = 0x4008;
    *(byte *)((longlong)plVar7 + lVar11 + 0x1a) =
         *(byte *)((longlong)plVar7 + lVar11 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar7 + lVar11 + 0x10) = &PTR_FUN_140060de0;
    *(char **)((longlong)plVar7 + lVar11 + 0x20) = "unsigned int";
    *(undefined8 *)((longlong)plVar7 + lVar11 + 0x28) = 0xc;
    break;
  case 0x6c:
    *param_1 = (longlong)(pbVar13 + 1);
    plVar5 = (longlong *)param_1[0x266];
    lVar11 = plVar5[1];
    plVar7 = plVar5;
    if (lVar11 - 0xfd0U < 0xfffffffffffff010) {
      uVar12 = 0x1000;
      plVar7 = malloc(0x1000);
      if (plVar7 == (longlong *)0x0) goto LAB_140039b0a;
      *plVar7 = (longlong)plVar5;
      plVar7[1] = 0;
      param_1[0x266] = (longlong)plVar7;
      lVar11 = 0;
    }
    plVar7[1] = lVar11 + 0x20;
    ppuVar8 = (undefined1 **)((longlong)plVar7 + lVar11 + 0x10);
    *(undefined2 *)((longlong)plVar7 + lVar11 + 0x18) = 0x4008;
    *(byte *)((longlong)plVar7 + lVar11 + 0x1a) =
         *(byte *)((longlong)plVar7 + lVar11 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar7 + lVar11 + 0x10) = &PTR_FUN_140060de0;
    puVar15 = &DAT_140064658;
    goto LAB_140039484;
  case 0x6d:
    *param_1 = (longlong)(pbVar13 + 1);
    plVar5 = (longlong *)param_1[0x266];
    lVar11 = plVar5[1];
    plVar7 = plVar5;
    if (lVar11 - 0xfd0U < 0xfffffffffffff010) {
      uVar12 = 0x1000;
      plVar7 = malloc(0x1000);
      if (plVar7 == (longlong *)0x0) goto LAB_140039b0a;
      *plVar7 = (longlong)plVar5;
      plVar7[1] = 0;
      param_1[0x266] = (longlong)plVar7;
      lVar11 = 0;
    }
    plVar7[1] = lVar11 + 0x20;
    lVar3 = (longlong)plVar7 + lVar11;
    *(undefined2 *)((longlong)plVar7 + lVar11 + 0x18) = 0x4008;
    *(byte *)((longlong)plVar7 + lVar11 + 0x1a) =
         *(byte *)((longlong)plVar7 + lVar11 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar7 + lVar11 + 0x10) = &PTR_FUN_140060de0;
    pcVar16 = "unsigned long";
LAB_14003907b:
    ppuVar8 = (undefined1 **)(lVar3 + 0x10);
    *(char **)((longlong)plVar7 + lVar11 + 0x20) = pcVar16;
    *(undefined8 *)((longlong)plVar7 + lVar11 + 0x28) = 0xd;
    break;
  case 0x6e:
    *param_1 = (longlong)(pbVar13 + 1);
    plVar5 = (longlong *)param_1[0x266];
    lVar11 = plVar5[1];
    plVar7 = plVar5;
    if (lVar11 - 0xfd0U < 0xfffffffffffff010) {
      uVar12 = 0x1000;
      plVar7 = malloc(0x1000);
      if (plVar7 == (longlong *)0x0) goto LAB_140039b0a;
      *plVar7 = (longlong)plVar5;
      plVar7[1] = 0;
      param_1[0x266] = (longlong)plVar7;
      lVar11 = 0;
    }
    plVar7[1] = lVar11 + 0x20;
    ppuVar8 = (undefined1 **)((longlong)plVar7 + lVar11 + 0x10);
    *(undefined2 *)((longlong)plVar7 + lVar11 + 0x18) = 0x4008;
    *(byte *)((longlong)plVar7 + lVar11 + 0x1a) =
         *(byte *)((longlong)plVar7 + lVar11 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar7 + lVar11 + 0x10) = &PTR_FUN_140060de0;
    *(char **)((longlong)plVar7 + lVar11 + 0x20) = "__int128";
    *(undefined8 *)((longlong)plVar7 + lVar11 + 0x28) = 8;
    break;
  case 0x6f:
    *param_1 = (longlong)(pbVar13 + 1);
    plVar5 = (longlong *)param_1[0x266];
    lVar11 = plVar5[1];
    plVar7 = plVar5;
    if (lVar11 - 0xfd0U < 0xfffffffffffff010) {
      uVar12 = 0x1000;
      plVar7 = malloc(0x1000);
      if (plVar7 == (longlong *)0x0) goto LAB_140039b0a;
      *plVar7 = (longlong)plVar5;
      plVar7[1] = 0;
      param_1[0x266] = (longlong)plVar7;
      lVar11 = 0;
    }
    plVar7[1] = lVar11 + 0x20;
    ppuVar8 = (undefined1 **)((longlong)plVar7 + lVar11 + 0x10);
    *(undefined2 *)((longlong)plVar7 + lVar11 + 0x18) = 0x4008;
    *(byte *)((longlong)plVar7 + lVar11 + 0x1a) =
         *(byte *)((longlong)plVar7 + lVar11 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar7 + lVar11 + 0x10) = &PTR_FUN_140060de0;
    *(char **)((longlong)plVar7 + lVar11 + 0x20) = "unsigned __int128";
    *(undefined8 *)((longlong)plVar7 + lVar11 + 0x28) = 0x11;
    break;
  case 0x73:
    *param_1 = (longlong)(pbVar13 + 1);
    plVar5 = (longlong *)param_1[0x266];
    lVar11 = plVar5[1];
    plVar7 = plVar5;
    if (lVar11 - 0xfd0U < 0xfffffffffffff010) {
      uVar12 = 0x1000;
      plVar7 = malloc(0x1000);
      if (plVar7 == (longlong *)0x0) goto LAB_140039b0a;
      *plVar7 = (longlong)plVar5;
      plVar7[1] = 0;
      param_1[0x266] = (longlong)plVar7;
      lVar11 = 0;
    }
    plVar7[1] = lVar11 + 0x20;
    lVar3 = (longlong)plVar7 + lVar11;
    *(undefined2 *)((longlong)plVar7 + lVar11 + 0x18) = 0x4008;
    *(byte *)((longlong)plVar7 + lVar11 + 0x1a) =
         *(byte *)((longlong)plVar7 + lVar11 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar7 + lVar11 + 0x10) = &PTR_FUN_140060de0;
    pcVar16 = "short";
LAB_140038e01:
    ppuVar8 = (undefined1 **)(lVar3 + 0x10);
    *(char **)((longlong)plVar7 + lVar11 + 0x20) = pcVar16;
    *(undefined8 *)((longlong)plVar7 + lVar11 + 0x28) = 5;
    break;
  case 0x74:
    *param_1 = (longlong)(pbVar13 + 1);
    plVar5 = (longlong *)param_1[0x266];
    lVar11 = plVar5[1];
    plVar7 = plVar5;
    if (lVar11 - 0xfd0U < 0xfffffffffffff010) {
      uVar12 = 0x1000;
      plVar7 = malloc(0x1000);
      if (plVar7 == (longlong *)0x0) goto LAB_140039b0a;
      *plVar7 = (longlong)plVar5;
      plVar7[1] = 0;
      param_1[0x266] = (longlong)plVar7;
      lVar11 = 0;
    }
    plVar7[1] = lVar11 + 0x20;
    ppuVar8 = (undefined1 **)((longlong)plVar7 + lVar11 + 0x10);
    *(undefined2 *)((longlong)plVar7 + lVar11 + 0x18) = 0x4008;
    *(byte *)((longlong)plVar7 + lVar11 + 0x1a) =
         *(byte *)((longlong)plVar7 + lVar11 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar7 + lVar11 + 0x10) = &PTR_FUN_140060de0;
    *(char **)((longlong)plVar7 + lVar11 + 0x20) = "unsigned short";
    *(undefined8 *)((longlong)plVar7 + lVar11 + 0x28) = 0xe;
    break;
  case 0x75:
    ppppppppuVar1 = (undefined1 ********)(pbVar13 + 1);
    *param_1 = (longlong)ppppppppuVar1;
    if ((ppppppppuVar20 != ppppppppuVar1) && (0xf5 < (byte)(*(byte *)ppppppppuVar1 - 0x3a))) {
      ppppppppuVar1 = (undefined1 ********)(pbVar13 + 2);
      ppuVar8 = (undefined1 **)((longlong)ppppppppuVar14 + -2);
      ppuVar22 = (undefined1 **)0x0;
      do {
        ppuVar21 = ppuVar22;
        ppuVar17 = ppuVar8;
        local_40 = ppppppppuVar1;
        *param_1 = (longlong)local_40;
        ppuVar22 = (undefined1 **)
                   ((longlong)(char)*(byte *)((longlong)local_40 + -1) + (longlong)ppuVar21 * 10 +
                   -0x30);
        if (local_40 == ppppppppuVar20) break;
        ppppppppuVar1 = (undefined1 ********)((longlong)local_40 + 1);
        ppuVar8 = (undefined1 **)((longlong)ppuVar17 + -1);
      } while ((byte)(*(byte *)local_40 - 0x30) < 10);
      if (ppuVar22 <= ppuVar17) {
        lVar11 = (longlong)(char)*(byte *)((longlong)local_40 + -1) + (longlong)ppuVar21 * 10;
        ppppppppuVar14 = (undefined1 ********)((longlong)local_40 + lVar11 + -0x30);
        *param_1 = (longlong)ppppppppuVar14;
        if (ppuVar22 != (undefined1 **)0x0) {
          local_38 = ppuVar22;
          if ((ppppppppuVar14 == ppppppppuVar20) || (*(byte *)ppppppppuVar14 != 0x49)) {
            ppuVar8 = (undefined1 **)
                      FUN_14003bda0((longlong)param_1,&local_40,ppppppppuVar20,ppuVar22);
          }
          else {
            *param_1 = (longlong)((longlong)local_40 + lVar11 + -0x2f);
            local_30 = (undefined1 *******)
                       FUN_1400383e0(param_1,ppppppppuVar14,ppppppppuVar20,ppuVar22);
            if (((local_30 == (undefined1 *******)0x0) ||
                (pcVar16 = (char *)*param_1, pcVar16 == (char *)param_1[1])) || (*pcVar16 != 'E'))
            goto switchD_14003977e_default;
            *param_1 = (longlong)(pcVar16 + 1);
            ppuVar8 = (undefined1 **)FUN_14004bcf0((longlong)param_1,&local_40,&local_30,ppuVar22);
          }
          goto LAB_140038f1c;
        }
      }
    }
switchD_14003977e_default:
    ppuVar8 = (undefined1 **)0x0;
    break;
  case 0x76:
    *param_1 = (longlong)(pbVar13 + 1);
    plVar5 = (longlong *)param_1[0x266];
    lVar11 = plVar5[1];
    plVar7 = plVar5;
    if (lVar11 - 0xfd0U < 0xfffffffffffff010) {
      uVar12 = 0x1000;
      plVar7 = malloc(0x1000);
      if (plVar7 == (longlong *)0x0) goto LAB_140039b0a;
      *plVar7 = (longlong)plVar5;
      plVar7[1] = 0;
      param_1[0x266] = (longlong)plVar7;
      lVar11 = 0;
    }
    plVar7[1] = lVar11 + 0x20;
    ppuVar8 = (undefined1 **)((longlong)plVar7 + lVar11 + 0x10);
    *(undefined2 *)((longlong)plVar7 + lVar11 + 0x18) = 0x4008;
    *(byte *)((longlong)plVar7 + lVar11 + 0x1a) =
         *(byte *)((longlong)plVar7 + lVar11 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar7 + lVar11 + 0x10) = &PTR_FUN_140060de0;
    puVar15 = &DAT_14006463d;
LAB_140039484:
    *(undefined **)((longlong)plVar7 + lVar11 + 0x20) = puVar15;
    *(undefined8 *)((longlong)plVar7 + lVar11 + 0x28) = 4;
    break;
  case 0x77:
    *param_1 = (longlong)(pbVar13 + 1);
    plVar5 = (longlong *)param_1[0x266];
    lVar11 = plVar5[1];
    plVar7 = plVar5;
    if (lVar11 - 0xfd0U < 0xfffffffffffff010) {
      uVar12 = 0x1000;
      plVar7 = malloc(0x1000);
      if (plVar7 == (longlong *)0x0) goto LAB_140039b0a;
      *plVar7 = (longlong)plVar5;
      plVar7[1] = 0;
      param_1[0x266] = (longlong)plVar7;
      lVar11 = 0;
    }
    plVar7[1] = lVar11 + 0x20;
    ppuVar8 = (undefined1 **)((longlong)plVar7 + lVar11 + 0x10);
    *(undefined2 *)((longlong)plVar7 + lVar11 + 0x18) = 0x4008;
    *(byte *)((longlong)plVar7 + lVar11 + 0x1a) =
         *(byte *)((longlong)plVar7 + lVar11 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar7 + lVar11 + 0x10) = &PTR_FUN_140060de0;
    *(char **)((longlong)plVar7 + lVar11 + 0x20) = "wchar_t";
    *(undefined8 *)((longlong)plVar7 + lVar11 + 0x28) = 7;
    break;
  case 0x78:
    *param_1 = (longlong)(pbVar13 + 1);
    plVar5 = (longlong *)param_1[0x266];
    lVar11 = plVar5[1];
    plVar7 = plVar5;
    if (lVar11 - 0xfd0U < 0xfffffffffffff010) {
      uVar12 = 0x1000;
      plVar7 = malloc(0x1000);
      if (plVar7 == (longlong *)0x0) goto LAB_140039b0a;
      *plVar7 = (longlong)plVar5;
      plVar7[1] = 0;
      param_1[0x266] = (longlong)plVar7;
      lVar11 = 0;
    }
    plVar7[1] = lVar11 + 0x20;
    ppuVar8 = (undefined1 **)((longlong)plVar7 + lVar11 + 0x10);
    *(undefined2 *)((longlong)plVar7 + lVar11 + 0x18) = 0x4008;
    *(byte *)((longlong)plVar7 + lVar11 + 0x1a) =
         *(byte *)((longlong)plVar7 + lVar11 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar7 + lVar11 + 0x10) = &PTR_FUN_140060de0;
    *(char **)((longlong)plVar7 + lVar11 + 0x20) = "long long";
    *(undefined8 *)((longlong)plVar7 + lVar11 + 0x28) = 9;
    break;
  case 0x79:
    *param_1 = (longlong)(pbVar13 + 1);
    plVar5 = (longlong *)param_1[0x266];
    lVar11 = plVar5[1];
    plVar7 = plVar5;
    if (lVar11 - 0xfd0U < 0xfffffffffffff010) {
      uVar12 = 0x1000;
      plVar7 = malloc(0x1000);
      if (plVar7 == (longlong *)0x0) goto LAB_140039b0a;
      *plVar7 = (longlong)plVar5;
      plVar7[1] = 0;
      param_1[0x266] = (longlong)plVar7;
      lVar11 = 0;
    }
    plVar7[1] = lVar11 + 0x20;
    ppuVar8 = (undefined1 **)((longlong)plVar7 + lVar11 + 0x10);
    *(undefined2 *)((longlong)plVar7 + lVar11 + 0x18) = 0x4008;
    *(byte *)((longlong)plVar7 + lVar11 + 0x1a) =
         *(byte *)((longlong)plVar7 + lVar11 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar7 + lVar11 + 0x10) = &PTR_FUN_140060de0;
    *(char **)((longlong)plVar7 + lVar11 + 0x20) = "unsigned long long";
    *(undefined8 *)((longlong)plVar7 + lVar11 + 0x28) = 0x12;
    break;
  case 0x7a:
    *param_1 = (longlong)(pbVar13 + 1);
    plVar5 = (longlong *)param_1[0x266];
    lVar11 = plVar5[1];
    plVar7 = plVar5;
    if (lVar11 - 0xfd0U < 0xfffffffffffff010) {
      uVar12 = 0x1000;
      plVar7 = malloc(0x1000);
      if (plVar7 == (longlong *)0x0) goto LAB_140039b0a;
      *plVar7 = (longlong)plVar5;
      plVar7[1] = 0;
      param_1[0x266] = (longlong)plVar7;
      lVar11 = 0;
    }
    plVar7[1] = lVar11 + 0x20;
    lVar3 = (longlong)plVar7 + lVar11;
    *(undefined2 *)((longlong)plVar7 + lVar11 + 0x18) = 0x4008;
    *(byte *)((longlong)plVar7 + lVar11 + 0x1a) =
         *(byte *)((longlong)plVar7 + lVar11 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar7 + lVar11 + 0x10) = &PTR_FUN_140060de0;
    puVar15 = &DAT_1400628ba;
LAB_140038cca:
    ppuVar8 = (undefined1 **)(lVar3 + 0x10);
    *(undefined **)((longlong)plVar7 + lVar11 + 0x20) = puVar15;
    *(undefined8 *)((longlong)plVar7 + lVar11 + 0x28) = 3;
  }
switchD_140038fe7_caseD_43:
  return ppuVar8;
}

