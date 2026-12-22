
int _printf(char *fmt,...)

{
  wchar_t wVar1;
  char acStack_7ffffffe [2147483598];
  
                    /* local function entry for global function printf at {@address 01013dd0} */
  wVar1 = _vfprintf((FILE *)0x1030650,fmt,acStack_7ffffffe + 0x80000026);
  return wVar1;
}

