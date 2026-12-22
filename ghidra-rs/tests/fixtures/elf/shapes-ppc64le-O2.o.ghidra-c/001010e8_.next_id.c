
long _next_id(void)

{
  int iVar1;
  int *unaff_r2;
  
                    /* local function entry for global function next_id at {@address 001010e0} */
  iVar1 = *unaff_r2;
  *unaff_r2 = iVar1 + 1;
  return (long)(iVar1 + 1);
}

