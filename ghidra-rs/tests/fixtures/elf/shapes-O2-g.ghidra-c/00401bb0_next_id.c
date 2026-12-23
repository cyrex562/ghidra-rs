
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

int next_id(void)

{
  next_id::id = next_id::id + 1;
  return next_id::id;
}

