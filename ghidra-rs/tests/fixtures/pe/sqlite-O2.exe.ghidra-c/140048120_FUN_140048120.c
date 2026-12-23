
void FUN_140048120(longlong param_1,int param_2,uint param_3,int *param_4)

{
  undefined8 *puVar1;
  longlong lVar2;
  longlong lVar3;
  undefined8 uVar4;
  ushort uVar5;
  ulonglong uVar6;
  
  if (*param_4 == 0) {
    lVar2 = *(longlong *)(param_1 + 0x60);
    uVar5 = *(ushort *)(lVar2 + (longlong)param_2 * 2);
    uVar5 = uVar5 << 8 | uVar5 >> 8;
    if (*(uint *)(*(longlong *)(param_1 + 0x48) + 0x38) < uVar5 + param_3) {
      FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                    0x11acd);
      *param_4 = 0xb;
    }
    else {
      lVar3 = *(longlong *)(param_1 + 0x50);
      uVar6 = (ulonglong)*(byte *)(param_1 + 9);
      uVar4 = FUN_14004ad10(param_1,(uint)uVar5,param_3);
      if ((int)uVar4 == 0) {
        uVar5 = *(short *)(param_1 + 0x18) - 1;
        *(ushort *)(param_1 + 0x18) = uVar5;
        if (uVar5 == 0) {
          *(undefined4 *)(lVar3 + 1 + uVar6) = 0;
          *(undefined1 *)(lVar3 + 7 + uVar6) = 0;
          *(undefined1 *)(lVar3 + 5 + uVar6) = *(undefined1 *)(*(longlong *)(param_1 + 0x48) + 0x39)
          ;
          *(undefined1 *)(lVar3 + 6 + uVar6) = *(undefined1 *)(*(longlong *)(param_1 + 0x48) + 0x38)
          ;
          *(uint *)(param_1 + 0x14) =
               (*(int *)(*(longlong *)(param_1 + 0x48) + 0x38) -
               ((uint)*(byte *)(param_1 + 10) + (uint)*(byte *)(param_1 + 9))) + -8;
        }
        else {
          puVar1 = (undefined8 *)(lVar2 + (longlong)param_2 * 2);
          FUN_1400d2ad0(puVar1,(undefined8 *)((longlong)puVar1 + 2),
                        (longlong)(int)(((uint)uVar5 - param_2) * 2));
          *(undefined1 *)(lVar3 + 3 + uVar6) = *(undefined1 *)(param_1 + 0x19);
          *(undefined1 *)(lVar3 + 4 + uVar6) = *(undefined1 *)(param_1 + 0x18);
          *(int *)(param_1 + 0x14) = *(int *)(param_1 + 0x14) + 2;
        }
      }
      else {
        *param_4 = (int)uVar4;
      }
    }
  }
  return;
}

