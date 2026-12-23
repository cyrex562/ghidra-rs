
void FUN_14009b8f0(undefined8 *param_1,char *param_2,char *param_3,char *param_4)

{
  ushort *puVar1;
  int iVar2;
  uint *puVar3;
  longlong lVar4;
  undefined8 *puVar5;
  char *pcVar6;
  char *pcVar7;
  
  if ((((param_2[4] & 8U) == 0) &&
      (pcVar6 = param_3, pcVar7 = param_4, puVar3 = FUN_14007bd30(param_3,param_2,param_3,param_4),
      (char)puVar3 == '\0')) &&
     ((lVar4 = FUN_140015cd0((ulonglong *)*param_1,(longlong)param_4), lVar4 == 0 ||
      (*(code **)(lVar4 + 0x18) == FUN_14009ba00)))) {
    iVar2 = *(int *)(param_1 + 2);
    if (0 < (longlong)iVar2) {
      param_4 = (char *)((longlong)iVar2 * 0x10);
      pcVar6 = (char *)0x0;
      do {
        pcVar7 = *(char **)(pcVar6 + param_1[4]);
        if ((*(int *)(pcVar7 + 0x2c) == *(int *)(param_2 + 0x2c)) &&
           (puVar1 = (ushort *)(pcVar7 + 0x30), pcVar7 = (char *)(ulonglong)*puVar1,
           *puVar1 == *(ushort *)(param_2 + 0x30))) {
          return;
        }
        pcVar6 = pcVar6 + 0x10;
      } while (param_4 != pcVar6);
    }
    puVar3 = FUN_14007bd30(param_2,param_4,pcVar6,pcVar7);
    if ((char)puVar3 == 'A') {
      *(undefined4 *)(param_1 + 3) = 1;
    }
    *(int *)(param_1 + 2) = iVar2 + 1;
    puVar5 = FUN_140032fe0(*(longlong *)*param_1,(undefined8 *)param_1[4],
                           (longlong)(iVar2 * 2 + 2) << 3);
    param_1[4] = puVar5;
    if (puVar5 == (undefined8 *)0x0) {
      *(undefined4 *)(param_1 + 2) = 0;
    }
    else {
      iVar2 = *(int *)(param_1 + 2);
      puVar5[(longlong)iVar2 * 2 + -2] = param_2;
      puVar5[(longlong)iVar2 * 2 + -1] = param_3;
    }
  }
  return;
}

