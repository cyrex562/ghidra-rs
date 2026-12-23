
undefined8 FUN_14000f0e0(undefined8 *param_1,uint param_2,double param_3,undefined8 param_4)

{
  longlong *plVar1;
  longlong *plVar2;
  uint uVar3;
  char *pcVar4;
  undefined8 uVar5;
  longlong lVar6;
  
  if (param_1 == (undefined8 *)0x0) {
    pcVar4 = "API called with NULL prepared statement";
  }
  else {
    plVar2 = (longlong *)*param_1;
    if (plVar2 != (longlong *)0x0) {
      if ((*(int *)((longlong)param_1 + 0x24) == 0x2df20da3) &&
         (*(int *)((longlong)param_1 + 0x34) < 0)) {
        if (((int)param_2 < 1) || ((int)*(short *)(param_1 + 4) < (int)param_2)) {
          *(undefined4 *)(plVar2 + 10) = 0x19;
          FUN_140020a40(plVar2,0x19);
          return 0x19;
        }
        lVar6 = (ulonglong)(param_2 - 1) * 0x38;
        plVar1 = (longlong *)(param_1[0x11] + lVar6);
        if (((*(byte *)(param_1[0x11] + 9 + lVar6) & 0x24) != 0) || ((int)plVar1[4] != 0)) {
          FUN_140032b50(plVar1);
          plVar2 = (longlong *)*param_1;
        }
        *(undefined2 *)(plVar1 + 1) = 1;
        *(undefined4 *)(plVar2 + 10) = 0;
        if (*(uint *)((longlong)param_1 + 0x11c) == 0) {
          return 0;
        }
        uVar3 = 0x80000000;
        if (param_2 < 0x20) {
          uVar3 = 1 << ((byte)(param_2 - 1) & 0x1f);
        }
        if ((*(uint *)((longlong)param_1 + 0x11c) & uVar3) == 0) {
          return 0;
        }
        *(uint *)(param_1 + 0x1a) = *(uint *)(param_1 + 0x1a) & 0xfffffffc | 1;
        return 0;
      }
      *(undefined4 *)(plVar2 + 10) = 0x15;
      FUN_140020a40(plVar2,0x15);
      FUN_140005f90(0x15,(undefined1 (*) [16])"bind on a busy prepared statement: [%s]",
                    (double)param_1[0x1f],param_4);
      uVar5 = 0x14f16;
      goto LAB_14000f1ae;
    }
    pcVar4 = "API called with finalized prepared statement";
  }
  FUN_140005f90(0x15,(undefined1 (*) [16])pcVar4,param_3,param_4);
  uVar5 = 0x14f0e;
LAB_14000f1ae:
  FUN_140005f90(0x15,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65303013837843e-314,uVar5);
  return 0x15;
}

