
void FUN_1400aa080(int *param_1,longlong *param_2)

{
  char *pcVar1;
  ushort uVar2;
  int iVar3;
  ulonglong uVar4;
  longlong lVar5;
  longlong *plVar6;
  longlong lVar7;
  ushort uVar8;
  
  if (((*(ushort *)((longlong)param_2 + 0x12) & 4) == 0) &&
     (((iVar3 = *param_1, iVar3 == 0 || ((*(byte *)(*param_2 + 4) & 1) != 0)) &&
      (uVar4 = *(ulonglong *)(param_1 + 0x16), (param_2[6] & uVar4) == 0)))) {
    *(ushort *)((longlong)param_2 + 0x12) = *(ushort *)((longlong)param_2 + 0x12) | 4;
    if (-1 < (longlong)(int)param_2[3]) {
      lVar5 = *(longlong *)(param_2[1] + 0x20);
      lVar7 = (longlong)(int)param_2[3] * 0x38;
      pcVar1 = (char *)(lVar5 + 0x16 + lVar7);
      *pcVar1 = *pcVar1 + -1;
      if (*pcVar1 == '\0') {
        plVar6 = (longlong *)(lVar5 + lVar7);
        uVar2 = *(ushort *)((longlong)plVar6 + 0x12);
        while ((((uVar2 & 4) == 0 && ((iVar3 == 0 || ((*(byte *)(*plVar6 + 4) & 1) != 0)))) &&
               ((plVar6[6] & uVar4) == 0))) {
          uVar8 = 0x200;
          if ((uVar2 & 0x400) == 0) {
            uVar8 = 4;
          }
          *(ushort *)((longlong)plVar6 + 0x12) = uVar8 | uVar2;
          if ((longlong)(int)plVar6[3] < 0) {
            return;
          }
          lVar5 = *(longlong *)(plVar6[1] + 0x20);
          lVar7 = (longlong)(int)plVar6[3] * 0x38;
          pcVar1 = (char *)(lVar5 + 0x16 + lVar7);
          *pcVar1 = *pcVar1 + -1;
          if (*pcVar1 != '\0') {
            return;
          }
          plVar6 = (longlong *)(lVar5 + lVar7);
          uVar2 = *(ushort *)((longlong)plVar6 + 0x12);
        }
      }
    }
  }
  return;
}

