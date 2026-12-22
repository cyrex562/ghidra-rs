
ulong sqlite3_strnicmp(long param_1,long param_2)

{
  ulong uVar1;
  
  if (param_1 == 0) {
    return (ulong)-(uint)(param_2 != 0);
  }
  if (param_2 == 0) {
    return 1;
  }
  uVar1 = sqlite3_strnicmp_part_0();
  return uVar1;
}

