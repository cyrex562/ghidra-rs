
/* WARNING: Removing unreachable block (ram,0x0005fbb0) */
/* WARNING: Removing unreachable block (ram,0x0005fbb8) */
/* WARNING: Unknown calling convention */

f64 fmin(f64 x,f64 y)

{
  uint local_18;
  uint local_10;
  
  local_10 = (uint)((ulonglong)x >> 0x20);
  local_18 = (uint)((ulonglong)y >> 0x20);
  return (f64)CONCAT44(local_10,local_18 ^ local_10);
}

