
void FUN_1400989a0(longlong param_1,longlong param_2)

{
  longlong *plVar1;
  int iVar2;
  longlong lVar3;
  longlong lVar4;
  undefined4 *puVar5;
  undefined4 uVar6;
  
  if (((*(byte *)(param_2 + 0x44) & 4) != 0) && (*(char *)(param_2 + 0x41) != '\0')) {
    puVar5 = (undefined4 *)((ulonglong)((uint)*(byte *)(param_2 + 0x40) * 0x60) + param_2 + 0x370);
    lVar4 = (ulonglong)*(byte *)(param_2 + 0x40) + 1;
    do {
      if (lVar4 + -1 == 0 || lVar4 < 1) {
        uVar6 = *(undefined4 *)(param_2 + 0x34);
        goto LAB_1400989fe;
      }
      plVar1 = (longlong *)(puVar5 + -8);
      puVar5 = puVar5 + -0x18;
      lVar4 = lVar4 + -1;
    } while ((*(byte *)(*plVar1 + 0x28) & 4) == 0);
    uVar6 = *puVar5;
LAB_1400989fe:
    iVar2 = *(int *)(param_1 + 0x98);
    lVar4 = (longlong)iVar2;
    if (iVar2 < *(int *)(param_1 + 0x9c)) {
      *(int *)(param_1 + 0x98) = iVar2 + 1;
      lVar3 = *(longlong *)(param_1 + 0x90);
      *(undefined8 *)(lVar3 + lVar4 * 0x18) = 0xb;
      *(undefined4 *)(lVar3 + 8 + lVar4 * 0x18) = uVar6;
      *(undefined4 *)(lVar3 + 0xc + lVar4 * 0x18) = 0;
      *(undefined8 *)(lVar3 + 0x10 + lVar4 * 0x18) = 0;
    }
    else {
      FUN_1400535b0(param_1,0xb,0,uVar6,0);
    }
  }
  return;
}

