
void bcopy(anyopaque *src,anyopaque *dst,usize len)

{
                    /* Unresolved local var: u8 * src_bytes@[???]
                       Unresolved local var: u8 * dst_bytes@[???] */
  memmoveFast(dst,src,len);
  return;
}

