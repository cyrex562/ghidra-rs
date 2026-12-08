
uint __cdecl FUN_00401e10(int param_1,int param_2)

{
  uint uVar1;
  int local_c;
  uint local_8;
  
  local_8 = 0xffff;
  for (local_c = 0; local_c < param_2; local_c = local_c + 1) {
    uVar1 = local_8 << 4 ^
            (uint)*(ushort *)
                   (&DAT_00404100 +
                   (local_8 >> 0xc ^ (int)(uint)*(byte *)(param_1 + local_c) >> 4) * 2);
    local_8 = (uVar1 << 4 ^
              (uint)*(ushort *)
                     (&DAT_00404100 +
                     ((uVar1 >> 0xc ^ (uint)*(byte *)(param_1 + local_c)) & 0xf) * 2)) & 0xffff;
  }
  return local_8;
}

