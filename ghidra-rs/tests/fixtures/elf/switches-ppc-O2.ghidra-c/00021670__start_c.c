
void _start_c(long *p)

{
                    /* Unresolved local var: int argc@[???]
                       Unresolved local var: char * * argv@[???] */
  __libc_start_main(main,*p,(char **)(p + 1),dummy,dummy,(_func_void_varargs *)0x0);
  return;
}

