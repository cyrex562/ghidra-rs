
usize malloc_usable_size(____align_8__u8 opt_old_base)

{
                    /* Unresolved local var: u8 * old_base@[???]
                       Unresolved local var: c.malloc.Header old_header@[???]
                       Unresolved local var: u32 old_size@[???] */
  if (opt_old_base == (____align_8__u8)0x0) {
    return 0;
  }
  return *(int *)(opt_old_base + -8) << 0x1b | *(uint *)(opt_old_base + -4) >> 5;
}

