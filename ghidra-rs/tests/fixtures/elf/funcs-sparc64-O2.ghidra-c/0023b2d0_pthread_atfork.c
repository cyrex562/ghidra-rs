
/* WARNING: Removing unreachable block (ram,0x0023b2d0) */
/* WARNING: Removing unreachable block (ram,0x0023b2f4) */

int pthread_atfork(__prepare *__prepare,__parent *__parent,__child *__child)

{
  undefined8 in_o5;
  
  __register_atfork(__prepare,__parent,__child,__start,0x38,in_o5);
  return (int)__prepare;
}

