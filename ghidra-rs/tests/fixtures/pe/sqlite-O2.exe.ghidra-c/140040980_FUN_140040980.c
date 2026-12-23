
void FUN_140040980(longlong *param_1,uint *param_2,longlong *param_3)

{
  longlong *plVar1;
  uint uVar2;
  byte *pbVar3;
  undefined1 *puVar4;
  byte *pbVar5;
  int iVar6;
  
  plVar1 = (longlong *)param_1[1];
  plVar1[1] = *param_1;
  pbVar5 = (byte *)plVar1[2];
  if (pbVar5 != (byte *)0x0) {
    pbVar3 = pbVar5;
    do {
      iVar6 = (int)param_2;
      if (iVar6 == 0) {
LAB_1400409c7:
        param_2 = (uint *)((ulonglong)param_2 & 0xffffffff);
        uVar2 = FUN_14002cfc0(pbVar5,iVar6,(byte *)0x0);
        if (uVar2 != 0) {
          return;
        }
        break;
      }
      if (*(int *)(pbVar3 + 0x50) == iVar6) {
        pbVar5 = pbVar3;
        goto LAB_1400409c7;
      }
      pbVar3 = *(byte **)(pbVar3 + 0x28);
    } while (pbVar3 != (byte *)0x0);
  }
  if (*(char *)((longlong)param_1 + 0x13) != '\0') {
    *(undefined1 *)((longlong)param_1 + 0x13) = 0;
    for (puVar4 = *(undefined1 **)(param_1[1] + 0x10); puVar4 != (undefined1 *)0x0;
        puVar4 = *(undefined1 **)(puVar4 + 0x28)) {
      if (((puVar4[1] & 0x10) != 0) &&
         (*(undefined1 *)((longlong)param_1 + 0x13) = 1, *(int *)(puVar4 + 0x50) == (int)param_2)) {
        *puVar4 = 1;
      }
    }
  }
  FUN_1400467c0(plVar1,param_2,0,param_3);
  return;
}

