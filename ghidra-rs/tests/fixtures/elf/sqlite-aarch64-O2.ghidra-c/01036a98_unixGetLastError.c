
int unixGetLastError(void)

{
  int *piVar1;
  
  piVar1 = __errno_location();
  return *piVar1;
}

