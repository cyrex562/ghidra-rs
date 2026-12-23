
undefined8 FUN_14002f020(longlong *param_1,undefined8 param_2,undefined8 *param_3)

{
  undefined1 *puVar1;
  longlong lVar2;
  undefined8 uVar3;
  int iVar4;
  undefined1 uVar5;
  undefined8 *local_28;
  
  uVar3 = (**(code **)(*param_1 + 0x108))(*param_1,param_2,&local_28);
  if ((int)uVar3 == 0) {
    puVar1 = (undefined1 *)local_28[2];
    iVar4 = (int)param_2;
    if (iVar4 == *(int *)(puVar1 + 4)) {
      local_28 = *(undefined8 **)(puVar1 + 0x70);
    }
    else {
      *(undefined8 *)(puVar1 + 0x50) = local_28[1];
      *(undefined8 **)(puVar1 + 0x70) = local_28;
      *(longlong **)(puVar1 + 0x48) = param_1;
      *(int *)(puVar1 + 4) = iVar4;
      uVar5 = 100;
      if (iVar4 != 1) {
        uVar5 = 0;
      }
      puVar1[9] = uVar5;
    }
    *param_3 = puVar1;
    if (*(short *)((longlong)local_28 + 0x36) < 2) {
      *puVar1 = 0;
      uVar3 = 0;
    }
    else {
      if ((*(byte *)((longlong)local_28 + 0x34) & 0x20) == 0) {
        FUN_1400208a0(local_28);
      }
      else {
        lVar2 = local_28[5];
        *(int *)(lVar2 + 0x98) = *(int *)(lVar2 + 0x98) + -1;
        local_28[4] = *(undefined8 *)(lVar2 + 0xa8);
        *(undefined8 **)(lVar2 + 0xa8) = local_28;
        (**(code **)(**(longlong **)(lVar2 + 0x48) + 0x90))
                  (*(longlong **)(lVar2 + 0x48),
                   (ulonglong)(*(int *)(local_28 + 6) - 1) * *(longlong *)(lVar2 + 0xc0),local_28[1]
                  );
      }
      *param_3 = 0;
      FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                    0x10917);
      uVar3 = 0xb;
    }
  }
  else {
    *param_3 = 0;
  }
  return uVar3;
}

