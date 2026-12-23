
bool pragmaVtabEof(long param_1)

{
  return *(long *)(param_1 + 8) == 0;
}

