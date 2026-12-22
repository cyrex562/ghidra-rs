
/* WARNING: Removing unreachable block (ram,0x0043e170) */
/* WARNING: Removing unreachable block (ram,0x0043e194) */

int pthread_atfork(__prepare *__prepare,__parent *__parent,__child *__child)

{
  undefined8 in_o5;
  
  __register_atfork(__prepare,__parent,__child,__start,0x20,in_o5);
  return (int)__prepare;
}

