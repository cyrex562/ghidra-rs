
void FUN_14002f6b0(longlong param_1,longlong param_2,ulonglong param_3,uint *param_4)

{
  uint uVar1;
  undefined1 local_40 [16];
  uint local_30;
  ushort local_2c;
  ushort local_2a;
  
  if (*param_4 == 0) {
    (**(code **)(param_1 + 0x80))(param_1,param_3,local_40);
    if (local_2c < local_30) {
      if ((*(ulonglong *)(param_2 + 0x58) < param_3) ||
         (local_2c + param_3 <= *(ulonglong *)(param_2 + 0x58))) {
        uVar1 = *(uint *)((param_3 - 4) + (ulonglong)local_2a);
        FUN_14002f2c0(*(longlong **)(param_1 + 0x48),
                      uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 |
                      uVar1 << 0x18,'\x03',*(uint *)(param_1 + 4),param_4);
      }
      else {
        FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                      0x105a9);
        *param_4 = 0xb;
      }
    }
  }
  return;
}

