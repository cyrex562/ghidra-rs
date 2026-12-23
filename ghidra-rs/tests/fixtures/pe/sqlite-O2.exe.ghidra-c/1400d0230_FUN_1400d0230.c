
void FUN_1400d0230(longlong param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  longlong lVar3;
  longlong lVar4;
  undefined8 *puVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  longlong *plVar8;
  
  uVar1 = *(uint *)(param_1 + 0x2c);
  if (param_2 <= uVar1) {
    uVar2 = *(uint *)(param_1 + 0x3c);
    if (uVar1 - param_2 < uVar2) {
      uVar6 = (ulonglong)param_2 % (ulonglong)uVar2;
      uVar7 = (ulonglong)uVar1 % (ulonglong)uVar2;
    }
    else {
      uVar7 = (ulonglong)((uVar2 >> 1) - 1);
      uVar6 = (ulonglong)(uVar2 >> 1);
    }
    while( true ) {
      puVar5 = *(undefined8 **)(*(longlong *)(param_1 + 0x40) + uVar6 * 8);
      if (puVar5 != (undefined8 *)0x0) {
        plVar8 = (longlong *)(*(longlong *)(param_1 + 0x40) + uVar6 * 8);
        do {
          if (*(uint *)(puVar5 + 2) < param_2) {
            plVar8 = puVar5 + 3;
          }
          else {
            *(int *)(param_1 + 0x38) = *(int *)(param_1 + 0x38) + -1;
            *plVar8 = puVar5[3];
            lVar3 = puVar5[5];
            if (lVar3 != 0) {
              lVar4 = puVar5[6];
              *(longlong *)(lVar4 + 0x28) = lVar3;
              *(longlong *)(lVar3 + 0x30) = lVar4;
              puVar5[5] = 0;
              *(int *)(puVar5[4] + 0x34) = *(int *)(puVar5[4] + 0x34) + -1;
            }
            FUN_1400d06d0(puVar5);
          }
          puVar5 = (undefined8 *)*plVar8;
        } while (puVar5 != (undefined8 *)0x0);
      }
      if ((int)uVar6 == (int)uVar7) break;
      uVar6 = (ulonglong)((int)uVar6 + 1) % (ulonglong)*(uint *)(param_1 + 0x3c);
    }
    *(uint *)(param_1 + 0x2c) = param_2 - 1;
  }
  return;
}

