
/* WARNING: Unknown calling convention */

f64 tan_f64(f64 x)

{
  bool bVar1;
  undefined *puVar2;
  uint uVar3;
  Elf32_Ehdr *pEVar4;
  Elf32_Ehdr aEStackY_1a58 [128];
  f64 in_stack_ffffffa8;
  undefined1 local_50 [48];
  f64 local_20;
  uint local_18 [6];
  
                    /* Unresolved local var: f64[2] y@[???]
                       Unresolved local var: u64 ix@[???]
                       Unresolved local var: i32 n@[???] */
  local_20._0_4_ = (undefined *)((ulonglong)x >> 0x20);
  if (((uint)local_20._0_4_ & 0x7fffffff) < 0x3fe921fc) {
    if (((uint)local_20._0_4_ >> 0x16 & 0x1ff) < 0xf9) {
      if (((ulonglong)x & 0x7ff0000000000000) == 0) {
        pEVar4 = aEStackY_1a58 + 0x80;
      }
      else {
        pEVar4 = (Elf32_Ehdr *)local_50;
      }
      goto LAB_00049f34;
    }
                    /* Unresolved local var: f64 x@[???]
                       Unresolved local var: f64 y@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 v@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 a@[???]
                       Unresolved local var: f64 w0@[???]
                       Unresolved local var: f64 a0@[???]
                       Unresolved local var: bool big@[???] */
    bVar1 = ((uint)local_20._0_4_ & 0x7ffffff8) < 0x3fe59428;
    if (!bVar1) {
      local_20._0_4_ = (undefined *)((uint)local_20._0_4_ >> 0x1f);
    }
    pEVar4 = (Elf32_Ehdr *)0x0;
    puVar2 = local_20._0_4_;
    if (bVar1) goto LAB_00049f34;
  }
  else {
    pEVar4 = (Elf32_Ehdr *)((uint)local_20._0_4_ >> 0x14 & 0x7ff);
    if ((Elf32_Ehdr *)0x7fe < pEVar4) goto LAB_00049f34;
    local_20 = x;
    uVar3 = rem_pio2(in_stack_ffffffa8,(f64 (*) [2])local_18);
                    /* Unresolved local var: f64 y@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 v@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 a@[???]
                       Unresolved local var: f64 w0@[???]
                       Unresolved local var: f64 a0@[???]
                       Unresolved local var: u32 hx@[???]
                       Unresolved local var: f64 x@[???]
                       Unresolved local var: bool big@[???] */
    if ((local_18[0] & 0x7ffffff8) < 0x3fe59428) {
      pEVar4 = (Elf32_Ehdr *)(uVar3 & 1);
      local_20._0_4_ = (undefined *)0x0;
      if ((uVar3 & 1) != 0) {
        local_20._0_4_ = (undefined *)0x0;
        pEVar4 = &__init_array_end;
      }
      goto LAB_00049f34;
    }
    local_20._0_4_ = &DAT_00010390;
    puVar2 = (undefined *)(local_18[0] >> 0x1f);
  }
  pEVar4 = (Elf32_Ehdr *)((uint)puVar2 & 1);
LAB_00049f34:
  return (f64)CONCAT44(pEVar4,local_20._0_4_);
}

