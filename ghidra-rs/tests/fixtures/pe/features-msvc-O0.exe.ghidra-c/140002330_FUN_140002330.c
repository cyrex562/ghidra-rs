
uint FUN_140002330(longlong param_1,int param_2)

{
  uint uVar1;
  uint local_18;
  int local_14;
  
  local_18 = 0xffff;
  for (local_14 = 0; local_14 < param_2; local_14 = local_14 + 1) {
    uVar1 = local_18 << 4 ^
            (uint)*(ushort *)
                   (&DAT_140005220 +
                   (ulonglong)(local_18 >> 0xc ^ (int)(uint)*(byte *)(param_1 + local_14) >> 4) * 2)
    ;
    local_18 = (uVar1 << 4 ^
               (uint)*(ushort *)
                      (&DAT_140005220 +
                      (ulonglong)((uVar1 >> 0xc ^ (uint)*(byte *)(param_1 + local_14)) & 0xf) * 2))
               & 0xffff;
  }
  return local_18;
}

