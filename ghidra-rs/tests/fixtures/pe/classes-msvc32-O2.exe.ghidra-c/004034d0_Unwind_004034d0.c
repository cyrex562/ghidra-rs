
void Unwind_004034d0(void)

{
  int unaff_EBP;
  
  if ((*(uint *)(unaff_EBP + -0x48) & 1) == 0) {
    return;
  }
  *(uint *)(unaff_EBP + -0x48) = *(uint *)(unaff_EBP + -0x48) & 0xfffffffe;
  FUN_00401520(*(int **)(unaff_EBP + -0x4c));
  return;
}

