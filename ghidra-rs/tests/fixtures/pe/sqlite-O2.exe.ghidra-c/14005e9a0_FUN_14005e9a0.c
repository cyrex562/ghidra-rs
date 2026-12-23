
void FUN_14005e9a0(longlong *param_1,char *param_2,undefined8 *param_3)

{
  longlong lVar1;
  short sVar2;
  ushort uVar3;
  longlong lVar4;
  longlong lVar5;
  byte *pbVar6;
  char cVar7;
  uint uVar8;
  
  lVar4 = param_1[0x27];
  if (lVar4 == 0) goto joined_r0x00014005ea28;
  if (*(char *)((longlong)param_1 + 0x10c) == '\x01') {
    FUN_1400117e0(param_1);
    goto joined_r0x00014005ea28;
  }
  lVar5 = *(longlong *)(lVar4 + 8);
  sVar2 = *(short *)(lVar4 + 0x36);
  lVar1 = lVar5 + (longlong)sVar2 * 0x18;
  if (*(short *)(lVar1 + -8) == 0) {
    if (param_3 == (undefined8 *)0x0) {
LAB_14005ebe6:
      *(short *)(lVar4 + 0x38) = *(short *)(lVar4 + 0x38) + -1;
      uVar8 = 0x20;
LAB_14005ebf1:
      uVar3 = *(ushort *)(lVar1 + -6);
      *(ushort *)(lVar1 + -6) = uVar3 | (ushort)uVar8;
      *(uint *)(lVar4 + 0x30) = *(uint *)(lVar4 + 0x30) | uVar8;
      if (((uVar3 & 1) != 0) && ((uVar3 & 0x60) != 0 || uVar8 != 0)) {
        FUN_1400117e0(param_1);
      }
      FUN_140081cc0(param_1,lVar4,lVar5 + (longlong)sVar2 * 0x18 + -0x18,param_2);
      return;
    }
    if (*(int *)(param_3 + 1) == 6) {
      pbVar6 = (byte *)*param_3;
      if (pbVar6 != (byte *)0x0) {
        cVar7 = 's';
        if ((*pbVar6 & 0xdf) == 0x53) {
          if ((pbVar6[1] & 0xdf) == 0x54) {
            if ((pbVar6[2] & 0xdf) == 0x4f) {
              if ((pbVar6[3] & 0xdf) == 0x52) {
                if ((pbVar6[4] & 0xdf) == 0x45) {
                  uVar8 = 0x40;
                  if ((pbVar6[5] & 0xdf) == 0x44) goto LAB_14005ebf1;
                  pbVar6 = pbVar6 + 5;
                  cVar7 = 'd';
                }
                else {
                  pbVar6 = pbVar6 + 4;
                  cVar7 = 'e';
                }
              }
              else {
                pbVar6 = pbVar6 + 3;
                cVar7 = 'r';
              }
            }
            else {
              pbVar6 = pbVar6 + 2;
              cVar7 = 'o';
            }
          }
          else {
            pbVar6 = pbVar6 + 1;
            cVar7 = 't';
          }
        }
        uVar8 = 0x40;
        if (cVar7 == (&DAT_1400fd2b0)[*pbVar6]) goto LAB_14005ebf1;
      }
    }
    else if ((*(int *)(param_3 + 1) == 7) && (pbVar6 = (byte *)*param_3, pbVar6 != (byte *)0x0)) {
      cVar7 = 'v';
      if ((*pbVar6 & 0xdf) == 0x56) {
        if ((pbVar6[1] & 0xdf) == 0x49) {
          if ((pbVar6[2] & 0xdf) == 0x52) {
            if ((pbVar6[3] & 0xdf) == 0x54) {
              if ((pbVar6[4] & 0xdf) == 0x55) {
                if ((pbVar6[5] & 0xdf) == 0x41) {
                  if ((pbVar6[6] & 0xdf) == 0x4c) goto LAB_14005ebe6;
                  pbVar6 = pbVar6 + 6;
                  cVar7 = 'l';
                }
                else {
                  pbVar6 = pbVar6 + 5;
                  cVar7 = 'a';
                }
              }
              else {
                pbVar6 = pbVar6 + 4;
                cVar7 = 'u';
              }
            }
            else {
              pbVar6 = pbVar6 + 3;
              cVar7 = 't';
            }
          }
          else {
            pbVar6 = pbVar6 + 2;
            cVar7 = 'r';
          }
        }
        else {
          pbVar6 = pbVar6 + 1;
          cVar7 = 'i';
        }
      }
      if (cVar7 == (&DAT_1400fd2b0)[*pbVar6]) goto LAB_14005ebe6;
    }
  }
  FUN_1400117e0(param_1);
joined_r0x00014005ea28:
  if (param_2 == (char *)0x0) {
    return;
  }
  FUN_14004fd70(*param_1,param_2);
  return;
}

