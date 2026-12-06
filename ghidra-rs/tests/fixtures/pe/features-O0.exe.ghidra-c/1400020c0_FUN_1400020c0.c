
uint FUN_1400020c0(longlong param_1,int param_2)

{
  uint uVar1;
  int local_1c;
  uint local_18;
  
  local_18 = 0xffff;
  for (local_1c = 0; local_1c < param_2; local_1c = local_1c + 1) {
    uVar1 = local_18 << 4 ^
            (uint)*(ushort *)
                   (&DAT_14002b330 +
                   (ulonglong)(local_18 >> 0xc ^ (int)(uint)*(byte *)(param_1 + local_1c) >> 4) * 2)
    ;
    local_18 = (uVar1 << 4 ^
               (uint)*(ushort *)
                      (&DAT_14002b330 +
                      (ulonglong)((uVar1 >> 0xc ^ (uint)*(byte *)(param_1 + local_1c)) & 0xf) * 2))
               & 0xffff;
  }
  return local_18;
}

