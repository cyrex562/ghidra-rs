
undefined8 FUN_1400c4710(longlong *param_1,undefined8 *param_2)

{
  byte bVar1;
  byte *pbVar2;
  longlong lVar3;
  char *pcVar4;
  char cVar5;
  ulonglong uVar6;
  char *pcVar7;
  
  pbVar2 = (byte *)*param_2;
  if (pbVar2 != (byte *)0x0) {
    bVar1 = *pbVar2;
    cVar5 = '\0';
    if ((ulonglong)bVar1 == 0) {
      pcVar7 = "sqlite_";
    }
    else {
      if ((bVar1 & 0xdf) == 0x53) {
        bVar1 = pbVar2[1];
        if ((ulonglong)bVar1 == 0) {
          pcVar7 = "qlite_";
          goto LAB_1400c488d;
        }
        if ((bVar1 & 0xdf) == 0x51) {
          bVar1 = pbVar2[2];
          if ((ulonglong)bVar1 == 0) {
            pcVar7 = "lite_";
            goto LAB_1400c488d;
          }
          if ((bVar1 & 0xdf) == 0x4c) {
            bVar1 = pbVar2[3];
            if ((ulonglong)bVar1 == 0) {
              pcVar7 = "ite_";
              goto LAB_1400c488d;
            }
            if ((bVar1 & 0xdf) == 0x49) {
              bVar1 = pbVar2[4];
              if ((ulonglong)bVar1 == 0) {
                pcVar7 = "te_";
                goto LAB_1400c488d;
              }
              if ((bVar1 & 0xdf) == 0x54) {
                bVar1 = pbVar2[5];
                if ((ulonglong)bVar1 == 0) {
                  pcVar7 = "e_";
                  goto LAB_1400c488d;
                }
                if ((bVar1 & 0xdf) == 0x45) {
                  uVar6 = (ulonglong)pbVar2[6];
                  if (uVar6 == 0) {
                    pcVar7 = "_";
                    goto LAB_1400c488d;
                  }
                  if (uVar6 == 0x5f) goto LAB_1400c48e3;
                  pcVar4 = &DAT_1400fd2b0 + uVar6;
                  pcVar7 = "_";
                }
                else {
                  pcVar4 = &DAT_1400fd2b0 + bVar1;
                  pcVar7 = "e_";
                }
              }
              else {
                pcVar4 = &DAT_1400fd2b0 + bVar1;
                pcVar7 = "te_";
              }
            }
            else {
              pcVar4 = &DAT_1400fd2b0 + bVar1;
              pcVar7 = "ite_";
            }
          }
          else {
            pcVar4 = &DAT_1400fd2b0 + bVar1;
            pcVar7 = "lite_";
          }
        }
        else {
          pcVar4 = &DAT_1400fd2b0 + bVar1;
          pcVar7 = "qlite_";
        }
      }
      else {
        pcVar4 = &DAT_1400fd2b0 + bVar1;
        pcVar7 = "sqlite_";
      }
      cVar5 = *pcVar4;
    }
LAB_1400c488d:
    if (cVar5 == (&DAT_1400fd2b0)[(byte)*pcVar7]) goto LAB_1400c48e3;
  }
  if (-1 < (short)*(uint *)(param_2 + 6)) {
    if ((*(uint *)(param_2 + 6) & 0x1000) == 0) {
      return 0;
    }
    lVar3 = *param_1;
    if ((*(byte *)(lVar3 + 0x33) & 0x10) == 0) {
      return 0;
    }
    if (*(longlong *)(lVar3 + 0x238) != 0) {
      return 0;
    }
    if (*(int *)(lVar3 + 0xe4) != 0) {
      return 0;
    }
    if ((0 < *(int *)(lVar3 + 0x21c)) && (*(longlong *)(lVar3 + 0x240) == 0)) {
      return 0;
    }
  }
LAB_1400c48e3:
  FUN_1400117e0(param_1);
  return 1;
}

