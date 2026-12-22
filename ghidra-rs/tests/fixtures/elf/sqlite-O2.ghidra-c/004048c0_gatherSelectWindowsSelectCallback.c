
bool gatherSelectWindowsSelectCallback(long param_1,long param_2)

{
  return *(long *)(param_1 + 0x28) != param_2;
}

