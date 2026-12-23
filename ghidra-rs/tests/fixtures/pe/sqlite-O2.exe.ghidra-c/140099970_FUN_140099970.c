
int * FUN_140099970(longlong *param_1,int *param_2,int *param_3,int param_4)

{
  int *piVar1;
  int iVar2;
  char *pcVar3;
  undefined8 uVar4;
  longlong lVar5;
  longlong lVar6;
  longlong *plVar7;
  char *pcVar8;
  int local_6c;
  longlong local_68;
  int local_5c;
  
  if (param_3 != (int *)0x0) {
    if (param_2 == (int *)0x0) {
      local_68 = 0;
      iVar2 = *param_3;
    }
    else {
      local_68 = (longlong)*param_2;
      iVar2 = *param_3;
    }
    if (0 < iVar2) {
      lVar6 = 0;
      local_68 = local_68 << 5;
      local_5c = param_4;
      do {
        lVar5 = *param_1;
        if (*(char **)(param_3 + lVar6 * 8 + 2) == (char *)0x0) {
          if (*(char *)(lVar5 + 99) != '\0') {
            return param_2;
          }
          if (local_5c != 0) {
LAB_140099ab1:
            pcVar3 = (char *)0x0;
            goto LAB_140099ab4;
          }
          pcVar3 = (char *)0x0;
          if (param_2 != (int *)0x0) goto LAB_140099ae1;
LAB_140099b10:
          param_2 = (int *)FUN_1400b0080(*param_1,pcVar3);
LAB_140099b1b:
          if (param_2 != (int *)0x0) goto LAB_1400999fc;
          param_2 = (int *)0x0;
        }
        else {
          pcVar3 = FUN_14007fd20(lVar5,*(char **)(param_3 + lVar6 * 8 + 2),0,(undefined8 *)0x0);
          if (*(char *)(lVar5 + 99) != '\0') {
            if (pcVar3 == (char *)0x0) {
              return param_2;
            }
            FUN_14004fd70(lVar5,pcVar3);
            return param_2;
          }
          if (local_5c != 0) {
            if (pcVar3 == (char *)0x0) goto LAB_140099ab1;
            pcVar8 = pcVar3;
            do {
              if ((*(uint *)(pcVar8 + 4) & 0x41000) == 0) goto LAB_140099ab7;
              if ((*(uint *)(pcVar8 + 4) & 0x40000) == 0) {
                plVar7 = (longlong *)(pcVar8 + 0x10);
              }
              else {
                plVar7 = (longlong *)(*(longlong *)(pcVar8 + 0x20) + 8);
              }
              pcVar8 = (char *)*plVar7;
            } while (pcVar8 != (char *)0x0);
LAB_140099ab4:
            pcVar8 = (char *)0x0;
LAB_140099ab7:
            uVar4 = FUN_140089ee0(pcVar8,&local_6c);
            if ((int)uVar4 != 0) {
              *pcVar8 = 'x';
              *(uint *)(pcVar8 + 4) = *(uint *)(pcVar8 + 4) & 0xcffffbff;
              pcVar8[8] = '\0';
              pcVar8[9] = '\0';
              pcVar8[10] = '\0';
              pcVar8[0xb] = '\0';
              pcVar8[0xc] = '\0';
              pcVar8[0xd] = '\0';
              pcVar8[0xe] = '\0';
              pcVar8[0xf] = '\0';
            }
          }
          if (param_2 == (int *)0x0) goto LAB_140099b10;
LAB_140099ae1:
          iVar2 = *param_2;
          lVar5 = (longlong)iVar2;
          if (param_2[1] <= iVar2) {
            param_2 = FUN_1400b0150(*param_1,param_2,pcVar3);
            goto LAB_140099b1b;
          }
          *param_2 = iVar2 + 1;
          piVar1 = param_2 + lVar5 * 8 + 4;
          piVar1[0] = 0;
          piVar1[1] = 0;
          piVar1[2] = 0;
          piVar1[3] = 0;
          (param_2 + lVar5 * 8 + 8)[0] = 0;
          (param_2 + lVar5 * 8 + 8)[1] = 0;
          *(char **)(param_2 + lVar5 * 8 + 2) = pcVar3;
LAB_1400999fc:
          *(char *)((longlong)param_2 + local_68 + 0x18 + lVar6 * 0x20) =
               (char)param_3[lVar6 * 8 + 6];
        }
        lVar6 = lVar6 + 1;
      } while (lVar6 < *param_3);
    }
  }
  return param_2;
}

