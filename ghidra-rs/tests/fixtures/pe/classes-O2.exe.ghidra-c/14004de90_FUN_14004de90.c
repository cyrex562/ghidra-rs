
undefined8 FUN_14004de90(longlong param_1,longlong *param_2,longlong *param_3)

{
  longlong *plVar1;
  byte bVar2;
  char cVar3;
  bool bVar4;
  void *pvVar5;
  ulonglong uVar6;
  undefined8 uVar7;
  longlong lVar8;
  longlong lVar9;
  longlong *plVar10;
  longlong lVar11;
  uint uVar12;
  
  lVar9 = *(longlong *)(param_1 + 0x10);
  if (((*(char *)(lVar9 + 8) == '\b') && (*(longlong *)(lVar9 + 0x18) == 4)) &&
     (**(int **)(lVar9 + 0x10) == 0x72616863)) {
    lVar9 = param_2[2];
    uVar6 = lVar9 + 1;
    if ((ulonglong)param_2[3] < uVar6) {
      uVar6 = param_2[3] * 2;
      if (uVar6 <= lVar9 + 0x3e1U) {
        uVar6 = lVar9 + 0x3e1U;
      }
      param_2[3] = uVar6;
      pvVar5 = realloc((void *)param_2[1],uVar6);
      param_2[1] = (longlong)pvVar5;
      if (pvVar5 == (void *)0x0) goto LAB_14004e68a;
      uVar6 = param_2[2] + 1;
      lVar8 = param_2[2];
    }
    else {
      pvVar5 = (void *)param_2[1];
      lVar8 = lVar9;
    }
    param_2[2] = uVar6;
    *(undefined1 *)((longlong)pvVar5 + lVar8) = 0x22;
    if (param_3[1] != 0) {
      plVar10 = (longlong *)*param_3;
      plVar1 = plVar10 + param_3[1];
      bVar4 = false;
      do {
        lVar8 = *plVar10;
        if (*(char *)(lVar8 + 8) != 'M') {
LAB_14004e604:
          (**(code **)(*param_2 + 0x28))(param_2,param_2[2],lVar9);
          param_2[2] = lVar9;
          goto LAB_14004e61f;
        }
        if (*(longlong *)(lVar8 + 0x28) == 0) {
          uVar12 = 0;
          if (!bVar4) goto LAB_14004e043;
LAB_14004dfcd:
          if (9 < uVar12 - 0x30) {
            switch(uVar12) {
            case 7:
              goto switchD_14004e057_caseD_7;
            case 8:
              goto switchD_14004e057_caseD_8;
            case 9:
              goto switchD_14004e057_caseD_9;
            case 10:
              goto switchD_14004e057_caseD_a;
            case 0xb:
              goto switchD_14004e057_caseD_b;
            case 0xc:
              goto switchD_14004e057_caseD_c;
            case 0xd:
              goto switchD_14004e057_caseD_d;
            default:
              goto switchD_14004e057_caseD_e;
            case 0x22:
              goto switchD_14004e057_caseD_22;
            case 0x41:
            case 0x42:
            case 0x43:
            case 0x44:
            case 0x45:
            case 0x46:
            case 0x61:
            case 0x62:
            case 99:
            case 100:
            case 0x65:
            case 0x66:
              break;
            case 0x5c:
              goto switchD_14004e057_caseD_5c;
            }
          }
          lVar8 = param_2[2];
          if ((ulonglong)param_2[3] < lVar8 + 2U) {
            uVar6 = param_2[3] * 2;
            if (uVar6 <= lVar8 + 0x3e2U) {
              uVar6 = lVar8 + 0x3e2U;
            }
            param_2[3] = uVar6;
            pvVar5 = realloc((void *)param_2[1],uVar6);
            param_2[1] = (longlong)pvVar5;
            if (pvVar5 == (void *)0x0) goto LAB_14004e68a;
            lVar8 = param_2[2];
          }
          else {
            pvVar5 = (void *)param_2[1];
          }
          *(undefined2 *)((longlong)pvVar5 + lVar8) = 0x2222;
          param_2[2] = param_2[2] + 2;
          goto LAB_14004e043;
        }
        uVar12 = 0;
        lVar11 = 0;
        do {
          if ((0x19 < (int)uVar12) ||
             (bVar2 = *(byte *)(*(longlong *)(lVar8 + 0x20) + lVar11), 9 < (byte)(bVar2 - 0x30)))
          goto LAB_14004e604;
          uVar12 = ((uint)bVar2 + uVar12 * 10) - 0x30;
          lVar11 = lVar11 + 1;
        } while (*(longlong *)(lVar8 + 0x28) != lVar11);
        if (0xff < (int)uVar12) goto LAB_14004e604;
        if (bVar4) goto LAB_14004dfcd;
LAB_14004e043:
        switch(uVar12) {
        case 7:
          goto switchD_14004e057_caseD_7;
        case 8:
switchD_14004e057_caseD_8:
          lVar8 = param_2[2];
          if ((ulonglong)param_2[3] < lVar8 + 2U) {
            uVar6 = param_2[3] * 2;
            if (uVar6 <= lVar8 + 0x3e2U) {
              uVar6 = lVar8 + 0x3e2U;
            }
            param_2[3] = uVar6;
            pvVar5 = realloc((void *)param_2[1],uVar6);
            param_2[1] = (longlong)pvVar5;
            if (pvVar5 == (void *)0x0) goto LAB_14004e68a;
            lVar8 = param_2[2];
          }
          else {
            pvVar5 = (void *)param_2[1];
          }
          *(undefined2 *)((longlong)pvVar5 + lVar8) = 0x625c;
          param_2[2] = param_2[2] + 2;
          break;
        case 9:
switchD_14004e057_caseD_9:
          lVar8 = param_2[2];
          if ((ulonglong)param_2[3] < lVar8 + 2U) {
            uVar6 = param_2[3] * 2;
            if (uVar6 <= lVar8 + 0x3e2U) {
              uVar6 = lVar8 + 0x3e2U;
            }
            param_2[3] = uVar6;
            pvVar5 = realloc((void *)param_2[1],uVar6);
            param_2[1] = (longlong)pvVar5;
            if (pvVar5 == (void *)0x0) goto LAB_14004e68a;
            lVar8 = param_2[2];
          }
          else {
            pvVar5 = (void *)param_2[1];
          }
          *(undefined2 *)((longlong)pvVar5 + lVar8) = 0x745c;
          param_2[2] = param_2[2] + 2;
          break;
        case 10:
switchD_14004e057_caseD_a:
          lVar8 = param_2[2];
          if ((ulonglong)param_2[3] < lVar8 + 2U) {
            uVar6 = param_2[3] * 2;
            if (uVar6 <= lVar8 + 0x3e2U) {
              uVar6 = lVar8 + 0x3e2U;
            }
            param_2[3] = uVar6;
            pvVar5 = realloc((void *)param_2[1],uVar6);
            param_2[1] = (longlong)pvVar5;
            if (pvVar5 == (void *)0x0) goto LAB_14004e68a;
            lVar8 = param_2[2];
          }
          else {
            pvVar5 = (void *)param_2[1];
          }
          *(undefined2 *)((longlong)pvVar5 + lVar8) = 0x6e5c;
          param_2[2] = param_2[2] + 2;
          break;
        case 0xb:
switchD_14004e057_caseD_b:
          lVar8 = param_2[2];
          if ((ulonglong)param_2[3] < lVar8 + 2U) {
            uVar6 = param_2[3] * 2;
            if (uVar6 <= lVar8 + 0x3e2U) {
              uVar6 = lVar8 + 0x3e2U;
            }
            param_2[3] = uVar6;
            pvVar5 = realloc((void *)param_2[1],uVar6);
            param_2[1] = (longlong)pvVar5;
            if (pvVar5 == (void *)0x0) goto LAB_14004e68a;
            lVar8 = param_2[2];
          }
          else {
            pvVar5 = (void *)param_2[1];
          }
          *(undefined2 *)((longlong)pvVar5 + lVar8) = 0x765c;
          param_2[2] = param_2[2] + 2;
          break;
        case 0xc:
switchD_14004e057_caseD_c:
          lVar8 = param_2[2];
          if ((ulonglong)param_2[3] < lVar8 + 2U) {
            uVar6 = param_2[3] * 2;
            if (uVar6 <= lVar8 + 0x3e2U) {
              uVar6 = lVar8 + 0x3e2U;
            }
            param_2[3] = uVar6;
            pvVar5 = realloc((void *)param_2[1],uVar6);
            param_2[1] = (longlong)pvVar5;
            if (pvVar5 == (void *)0x0) goto LAB_14004e68a;
            lVar8 = param_2[2];
          }
          else {
            pvVar5 = (void *)param_2[1];
          }
          *(undefined2 *)((longlong)pvVar5 + lVar8) = 0x665c;
          param_2[2] = param_2[2] + 2;
          break;
        case 0xd:
switchD_14004e057_caseD_d:
          lVar8 = param_2[2];
          if ((ulonglong)param_2[3] < lVar8 + 2U) {
            uVar6 = param_2[3] * 2;
            if (uVar6 <= lVar8 + 0x3e2U) {
              uVar6 = lVar8 + 0x3e2U;
            }
            param_2[3] = uVar6;
            pvVar5 = realloc((void *)param_2[1],uVar6);
            param_2[1] = (longlong)pvVar5;
            if (pvVar5 == (void *)0x0) goto LAB_14004e68a;
            lVar8 = param_2[2];
          }
          else {
            pvVar5 = (void *)param_2[1];
          }
          *(undefined2 *)((longlong)pvVar5 + lVar8) = 0x725c;
          param_2[2] = param_2[2] + 2;
          break;
        default:
switchD_14004e057_caseD_e:
          if (0x1f < (int)uVar12 && uVar12 != 0x7f) {
            lVar8 = param_2[2];
            uVar6 = lVar8 + 1;
            if ((ulonglong)param_2[3] < uVar6) {
              uVar6 = param_2[3] * 2;
              if (uVar6 <= lVar8 + 0x3e1U) {
                uVar6 = lVar8 + 0x3e1U;
              }
              param_2[3] = uVar6;
              pvVar5 = realloc((void *)param_2[1],uVar6);
              param_2[1] = (longlong)pvVar5;
              if (pvVar5 == (void *)0x0) goto LAB_14004e68a;
              lVar8 = param_2[2];
              uVar6 = lVar8 + 1;
            }
            else {
              pvVar5 = (void *)param_2[1];
            }
            param_2[2] = uVar6;
            *(char *)((longlong)pvVar5 + lVar8) = (char)uVar12;
            break;
          }
          lVar8 = param_2[2];
          uVar6 = lVar8 + 1;
          if ((ulonglong)param_2[3] < uVar6) {
            uVar6 = param_2[3] * 2;
            if (uVar6 <= lVar8 + 0x3e1U) {
              uVar6 = lVar8 + 0x3e1U;
            }
            param_2[3] = uVar6;
            pvVar5 = realloc((void *)param_2[1],uVar6);
            param_2[1] = (longlong)pvVar5;
            if (pvVar5 == (void *)0x0) goto LAB_14004e68a;
            lVar8 = param_2[2];
            uVar6 = lVar8 + 1;
          }
          else {
            pvVar5 = (void *)param_2[1];
          }
          param_2[2] = uVar6;
          *(undefined1 *)((longlong)pvVar5 + lVar8) = 0x5c;
          if (7 < (int)uVar12) {
            lVar8 = param_2[2];
            uVar6 = lVar8 + 1;
            if ((ulonglong)param_2[3] < uVar6) {
              uVar6 = param_2[3] * 2;
              if (uVar6 <= lVar8 + 0x3e1U) {
                uVar6 = lVar8 + 0x3e1U;
              }
              param_2[3] = uVar6;
              pvVar5 = realloc((void *)param_2[1],uVar6);
              param_2[1] = (longlong)pvVar5;
              if (pvVar5 == (void *)0x0) goto LAB_14004e68a;
              lVar8 = param_2[2];
              uVar6 = lVar8 + 1;
            }
            else {
              pvVar5 = (void *)param_2[1];
            }
            param_2[2] = uVar6;
            *(undefined1 *)((longlong)pvVar5 + lVar8) = 0x78;
            if (0xf < uVar12) {
              cVar3 = "0123456789ABCDEF"[uVar12 >> 4];
              lVar8 = param_2[2];
              uVar6 = lVar8 + 1;
              if ((ulonglong)param_2[3] < uVar6) {
                uVar6 = param_2[3] * 2;
                if (uVar6 <= lVar8 + 0x3e1U) {
                  uVar6 = lVar8 + 0x3e1U;
                }
                param_2[3] = uVar6;
                pvVar5 = realloc((void *)param_2[1],uVar6);
                param_2[1] = (longlong)pvVar5;
                if (pvVar5 == (void *)0x0) goto LAB_14004e68a;
                lVar8 = param_2[2];
                uVar6 = lVar8 + 1;
              }
              else {
                pvVar5 = (void *)param_2[1];
              }
              param_2[2] = uVar6;
              *(char *)((longlong)pvVar5 + lVar8) = cVar3;
            }
          }
          cVar3 = "0123456789ABCDEF"[uVar12 & 0xf];
          lVar8 = param_2[2];
          uVar6 = lVar8 + 1;
          if ((ulonglong)param_2[3] < uVar6) {
            uVar6 = param_2[3] * 2;
            if (uVar6 <= lVar8 + 0x3e1U) {
              uVar6 = lVar8 + 0x3e1U;
            }
            param_2[3] = uVar6;
            pvVar5 = realloc((void *)param_2[1],uVar6);
            param_2[1] = (longlong)pvVar5;
            if (pvVar5 == (void *)0x0) goto LAB_14004e68a;
            lVar8 = param_2[2];
            uVar6 = lVar8 + 1;
          }
          else {
            pvVar5 = (void *)param_2[1];
          }
          param_2[2] = uVar6;
          *(char *)((longlong)pvVar5 + lVar8) = cVar3;
          bVar4 = true;
          goto LAB_14004e4fd;
        case 0x22:
switchD_14004e057_caseD_22:
          lVar8 = param_2[2];
          if ((ulonglong)param_2[3] < lVar8 + 2U) {
            uVar6 = param_2[3] * 2;
            if (uVar6 <= lVar8 + 0x3e2U) {
              uVar6 = lVar8 + 0x3e2U;
            }
            param_2[3] = uVar6;
            pvVar5 = realloc((void *)param_2[1],uVar6);
            param_2[1] = (longlong)pvVar5;
            if (pvVar5 == (void *)0x0) goto LAB_14004e68a;
            lVar8 = param_2[2];
          }
          else {
            pvVar5 = (void *)param_2[1];
          }
          *(undefined2 *)((longlong)pvVar5 + lVar8) = 0x225c;
          param_2[2] = param_2[2] + 2;
          break;
        case 0x5c:
switchD_14004e057_caseD_5c:
          lVar8 = param_2[2];
          if ((ulonglong)param_2[3] < lVar8 + 2U) {
            uVar6 = param_2[3] * 2;
            if (uVar6 <= lVar8 + 0x3e2U) {
              uVar6 = lVar8 + 0x3e2U;
            }
            param_2[3] = uVar6;
            pvVar5 = realloc((void *)param_2[1],uVar6);
            param_2[1] = (longlong)pvVar5;
            if (pvVar5 == (void *)0x0) goto LAB_14004e68a;
            lVar8 = param_2[2];
          }
          else {
            pvVar5 = (void *)param_2[1];
          }
          *(undefined2 *)((longlong)pvVar5 + lVar8) = 0x5c5c;
          param_2[2] = param_2[2] + 2;
        }
LAB_14004e4fb:
        bVar4 = false;
LAB_14004e4fd:
        plVar10 = plVar10 + 1;
      } while (plVar10 != plVar1);
    }
    lVar9 = param_2[2];
    uVar6 = lVar9 + 1;
    if ((ulonglong)param_2[3] < uVar6) {
      uVar6 = param_2[3] * 2;
      if (uVar6 <= lVar9 + 0x3e1U) {
        uVar6 = lVar9 + 0x3e1U;
      }
      param_2[3] = uVar6;
      pvVar5 = realloc((void *)param_2[1],uVar6);
      param_2[1] = (longlong)pvVar5;
      if (pvVar5 == (void *)0x0) {
LAB_14004e68a:
                    /* WARNING: Subroutine does not return */
        abort();
      }
      lVar9 = param_2[2];
      uVar6 = lVar9 + 1;
    }
    else {
      pvVar5 = (void *)param_2[1];
    }
    param_2[2] = uVar6;
    *(undefined1 *)((longlong)pvVar5 + lVar9) = 0x22;
    uVar7 = CONCAT71((int7)((ulonglong)pvVar5 >> 8),1);
  }
  else {
LAB_14004e61f:
    uVar7 = 0;
  }
  return uVar7;
switchD_14004e057_caseD_7:
  lVar8 = param_2[2];
  if ((ulonglong)param_2[3] < lVar8 + 2U) {
    uVar6 = param_2[3] * 2;
    if (uVar6 <= lVar8 + 0x3e2U) {
      uVar6 = lVar8 + 0x3e2U;
    }
    param_2[3] = uVar6;
    pvVar5 = realloc((void *)param_2[1],uVar6);
    param_2[1] = (longlong)pvVar5;
    if (pvVar5 == (void *)0x0) goto LAB_14004e68a;
    lVar8 = param_2[2];
  }
  else {
    pvVar5 = (void *)param_2[1];
  }
  *(undefined2 *)((longlong)pvVar5 + lVar8) = 0x615c;
  param_2[2] = param_2[2] + 2;
  goto LAB_14004e4fb;
}

