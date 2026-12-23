
void disableTerm(int *param_1,long *param_2)

{
  int iVar1;
  uint uVar2;
  ushort uVar3;
  char cVar4;
  ulong uVar5;
  long *plVar6;
  ushort uVar7;
  ushort *puVar8;
  
  if (((*(ushort *)((long)param_2 + 0x12) >> 2 & 1) == 0) &&
     (((iVar1 = *param_1, iVar1 == 0 || ((*(byte *)(*param_2 + 4) & 1) != 0)) &&
      (uVar5 = *(ulong *)(param_1 + 0x16), (param_2[6] & uVar5) == 0)))) {
    *(ushort *)((long)param_2 + 0x12) = *(ushort *)((long)param_2 + 0x12) | 4;
    if (-1 < (int)*(uint *)(param_2 + 3)) {
      plVar6 = (long *)(*(long *)(param_2[1] + 0x20) + (ulong)*(uint *)(param_2 + 3) * 0x38);
      cVar4 = *(char *)((long)plVar6 + 0x16) + -1;
      *(char *)((long)plVar6 + 0x16) = cVar4;
      if (cVar4 == '\0') {
        puVar8 = (ushort *)((long)plVar6 + 0x12);
        uVar3 = *puVar8;
        while ((((uVar3 >> 2 & 1) == 0 && ((iVar1 == 0 || ((*(byte *)(*plVar6 + 4) & 1) != 0)))) &&
               ((plVar6[6] & uVar5) == 0))) {
          uVar2 = *(uint *)(plVar6 + 3);
          uVar7 = 4;
          if ((uVar3 & 0x400) != 0) {
            uVar7 = 0x200;
          }
          *puVar8 = uVar7 | uVar3;
          if ((int)uVar2 < 0) {
            return;
          }
          plVar6 = (long *)(*(long *)(plVar6[1] + 0x20) + (ulong)uVar2 * 0x38);
          cVar4 = *(char *)((long)plVar6 + 0x16) + -1;
          *(char *)((long)plVar6 + 0x16) = cVar4;
          if (cVar4 != '\0') {
            return;
          }
          puVar8 = (ushort *)((long)plVar6 + 0x12);
          uVar3 = *puVar8;
        }
      }
    }
  }
  return;
}

