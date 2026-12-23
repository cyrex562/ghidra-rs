
char * FUN_140089930(undefined8 *param_1,char *param_2)

{
  longlong *plVar1;
  short sVar2;
  int *piVar3;
  longlong lVar4;
  char *pcVar5;
  uint uVar6;
  longlong lVar7;
  longlong lVar8;
  undefined8 local_48;
  undefined8 local_40;
  undefined8 *local_30;
  
  if (*param_2 == -0x77) {
    local_40 = *(undefined8 *)(*(longlong *)(param_2 + 0x20) + 0x28);
    pcVar5 = *(char **)(*(longlong *)(*(longlong *)(param_2 + 0x20) + 0x20) + 8);
LAB_140089a00:
    local_48 = *param_1;
    local_30 = param_1;
    pcVar5 = FUN_140089930(&local_48,pcVar5);
  }
  else {
    if (*param_2 == -0x5a) {
      sVar2 = *(short *)(param_2 + 0x30);
      uVar6 = (uint)sVar2;
      lVar7 = 0;
      do {
        piVar3 = (int *)param_1[1];
        if (0 < (longlong)*piVar3) {
          lVar8 = 0;
          do {
            if (*(int *)((longlong)piVar3 + lVar8 + 0x4c) == *(int *)(param_2 + 0x2c)) {
              lVar4 = *(longlong *)((longlong)piVar3 + lVar8 + 0x28);
              lVar7 = *(longlong *)((longlong)piVar3 + lVar8 + 0x30);
              goto joined_r0x0001400899bd;
            }
            lVar8 = lVar8 + 0x70;
          } while ((longlong)*piVar3 * 0x70 != lVar8);
        }
        param_1 = (undefined8 *)param_1[3];
        lVar4 = 0;
joined_r0x0001400899bd:
      } while ((param_1 != (undefined8 *)0x0) && (lVar4 == 0));
      if (lVar4 != 0) {
        if (lVar7 != 0) {
          if (sVar2 < 0) {
            return (char *)0x0;
          }
          if (**(int **)(lVar7 + 0x20) <= (int)uVar6) {
            return (char *)0x0;
          }
          pcVar5 = *(char **)(*(int **)(lVar7 + 0x20) + (ulonglong)uVar6 * 8 + 2);
          local_40 = *(undefined8 *)(lVar7 + 0x28);
          goto LAB_140089a00;
        }
        if (sVar2 < 0) {
          return "INTEGER";
        }
        plVar1 = (longlong *)(*(longlong *)(lVar4 + 8) + (ulonglong)uVar6 * 0x18);
        if ((*(byte *)(*(longlong *)(lVar4 + 8) + 0x12 + (ulonglong)uVar6 * 0x18) & 4) != 0) {
          lVar7 = *plVar1;
          lVar8 = FUN_1400d1d60(lVar7);
          return (char *)(lVar8 + lVar7 + 1);
        }
        uVar6 = *(uint *)(plVar1 + 1) >> 4 & 0xf;
        if (uVar6 != 0) {
          return *(char **)(&DAT_14011cc28 + (ulonglong)uVar6 * 8);
        }
      }
    }
    pcVar5 = (char *)0x0;
  }
  return pcVar5;
}

