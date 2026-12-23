
undefined8 memdbTruncate(long param_1,long param_2)

{
  if (**(long **)(param_1 + 8) < param_2) {
    return 0xb;
  }
  **(long **)(param_1 + 8) = param_2;
  return 0;
}

