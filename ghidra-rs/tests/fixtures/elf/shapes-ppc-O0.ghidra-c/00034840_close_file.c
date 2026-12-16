
void close_file(FILE *f)

{
  undefined4 unaff__r30;
  undefined4 unaff__r31;
  
  if (f != (FILE *)0x0) {
    if (-1 < f->lock) {
      __lockfile((FILE_conflict *)f);
    }
    if (f->wpos != f->wbase) {
      (*f->write)(f,(uchar *)0x0,0);
    }
    if (f->rpos != f->rend) {
      (*f->seek)(f,CONCAT44(unaff__r30,unaff__r31),(int)f->rend);
    }
  }
  return;
}

