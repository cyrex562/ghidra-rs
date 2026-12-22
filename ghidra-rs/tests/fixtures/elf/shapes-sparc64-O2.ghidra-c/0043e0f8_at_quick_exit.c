
/* WARNING: Removing unreachable block (ram,0x0043e0f8) */
/* WARNING: Removing unreachable block (ram,0x0043e11c) */

int at_quick_exit(__func *__func)

{
  undefined8 in_o3;
  undefined8 in_o4;
  undefined8 in_o5;
  
  __cxa_at_quick_exit(__func,__start,0x20,in_o3,in_o4,in_o5);
  return (int)__func;
}

