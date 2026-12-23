
void FUN_140025b20(longlong param_1,undefined4 param_2,undefined4 param_3,uint *param_4,
                  uint *param_5)

{
  uint *puVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  int iVar5;
  uint *puVar6;
  
  *(char *)param_5 = (char)((uint)param_2 >> 0x18);
  *(char *)((longlong)param_5 + 1) = (char)((uint)param_2 >> 0x10);
  *(char *)((longlong)param_5 + 2) = (char)((uint)param_2 >> 8);
  *(char *)((longlong)param_5 + 3) = (char)param_2;
  *(char *)(param_5 + 1) = (char)((uint)param_3 >> 0x18);
  *(char *)((longlong)param_5 + 5) = (char)((uint)param_3 >> 0x10);
  *(char *)((longlong)param_5 + 6) = (char)((uint)param_3 >> 8);
  *(char *)((longlong)param_5 + 7) = (char)param_3;
  if (*(int *)(param_1 + 0x7c) == 0) {
    *(undefined8 *)(param_5 + 2) = *(undefined8 *)(param_1 + 0x68);
    iVar5 = *(int *)(param_1 + 100);
    iVar4 = *(int *)(param_1 + 0x60) + iVar5;
    uVar2 = *param_5;
    if (*(char *)(param_1 + 0x55) == '\0') {
      iVar4 = iVar4 + uVar2;
      iVar5 = iVar5 + param_5[1] + iVar4;
      *(int *)(param_1 + 0x60) = iVar4;
      *(int *)(param_1 + 100) = iVar5;
      puVar6 = (uint *)((longlong)*(int *)(param_1 + 0x38) + (longlong)param_4);
      do {
        iVar4 = iVar4 + iVar5 + *param_4;
        puVar1 = param_4 + 1;
        param_4 = param_4 + 2;
        iVar5 = iVar5 + *puVar1 + iVar4;
      } while (param_4 < puVar6);
    }
    else {
      iVar4 = iVar4 + (uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 |
                      uVar2 << 0x18);
      uVar2 = param_5[1];
      iVar5 = (uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 | uVar2 << 0x18) +
              iVar5 + iVar4;
      *(int *)(param_1 + 0x60) = iVar4;
      *(int *)(param_1 + 100) = iVar5;
      puVar6 = (uint *)((longlong)*(int *)(param_1 + 0x38) + (longlong)param_4);
      do {
        uVar2 = *param_4;
        uVar3 = param_4[1];
        iVar4 = iVar4 + iVar5 +
                (uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 | uVar2 << 0x18);
        iVar5 = (uVar3 >> 0x18 | (uVar3 & 0xff0000) >> 8 | (uVar3 & 0xff00) << 8 | uVar3 << 0x18) +
                iVar5 + iVar4;
        param_4 = param_4 + 2;
      } while (param_4 < puVar6);
    }
    *(int *)(param_1 + 0x60) = iVar4;
    *(int *)(param_1 + 100) = iVar5;
    *(char *)(param_5 + 4) = (char)((uint)iVar4 >> 0x18);
    *(char *)((longlong)param_5 + 0x11) = (char)((uint)iVar4 >> 0x10);
    *(char *)((longlong)param_5 + 0x12) = (char)((uint)iVar4 >> 8);
    *(char *)((longlong)param_5 + 0x13) = (char)iVar4;
    uVar2 = *(uint *)(param_1 + 100);
    param_5[5] = uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 | uVar2 << 0x18;
  }
  else {
    param_5[2] = 0;
    param_5[3] = 0;
    param_5[4] = 0;
    param_5[5] = 0;
  }
  return;
}

