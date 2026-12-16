
i32 * wmemmove(i32 *dest,i32 *src,usize len)

{
  memmoveFast((____u8)dest,(____u8)src,len << 2);
  return dest;
}

