
off_t __stdio_seek(FILE *f,off_t off,int whence)

{
  undefined4 unaff__r31;
  ulonglong uVar1;
  undefined4 in_stack_fffffff8;
  
  uVar1 = __lseek(f->fd,CONCAT44(in_stack_fffffff8,unaff__r31),whence);
  return CONCAT44((int)(uVar1 >> 0x20),(int)uVar1);
}

