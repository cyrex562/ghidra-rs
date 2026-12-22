
void FUN_ram_00100a64(void)

{
  undefined4 *puVar1;
  undefined4 unaff_s0_lo;
  undefined8 unaff_s1;
  
  puVar1 = (undefined4 *)FUN_ram_00100a64();
  *puVar1 = unaff_s0_lo;
  *(undefined8 *)(puVar1 + 2) = unaff_s1;
  return;
}

