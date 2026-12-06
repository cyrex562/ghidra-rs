
undefined * month_of(int param_1)

{
  undefined *puVar1;
  
  puVar1 = &DAT_0040303f;
  if (param_1 - 1U < 0xc) {
    puVar1 = (&month_name)[(int)(param_1 - 1U)];
  }
  return puVar1;
}

