
/* WARNING: Unknown calling convention */

f64 sin_f64(f64 x)

{
  uint uVar1;
  Elf32_Ehdr *pEVar2;
  undefined8 uVar3;
  f64 in_stack_ffffffc8;
  undefined1 local_30 [8];
  undefined1 local_28 [8];
  f64 local_20;
  f64 local_18 [3];
  
                    /* Unresolved local var: f64[2] y@[???]
                       Unresolved local var: u64 ix@[???]
                       Unresolved local var: i32 n@[???] */
  local_20._0_4_ = (uint)((ulonglong)x >> 0x20);
  uVar3 = 0x3fe921fb;
  pEVar2 = (Elf32_Ehdr *)(local_20._0_4_ >> 0x14 & 0x7ff);
  if ((local_20._0_4_ & 0x7fffffff) < 0x3fe921fc) {
    if (pEVar2 < (Elf32_Ehdr *)0x3e5) {
      if (pEVar2 == (Elf32_Ehdr *)0x0) {
        pEVar2 = (Elf32_Ehdr *)local_30;
      }
      else {
        pEVar2 = (Elf32_Ehdr *)local_28;
      }
    }
    else {
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 v@[???] */
      pEVar2 = &__init_array_end;
    }
  }
  else if (pEVar2 < (Elf32_Ehdr *)0x7ff) {
    local_20 = x;
    uVar1 = rem_pio2(in_stack_ffffffc8,(f64 (*) [2])local_18);
    if ((uVar1 & 3) < 2) {
      if ((uVar1 & 3) == 0) {
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 v@[???]
                       Unresolved local var: f64 r@[???] */
        pEVar2 = &__init_array_end;
      }
      else {
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 zs@[???]
                       Unresolved local var: f64 hz@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 w@[???] */
        pEVar2 = &__init_array_end;
      }
    }
    else {
      pEVar2 = &__init_array_end;
    }
  }
  return (f64)CONCAT44(pEVar2,(int)uVar3);
}

