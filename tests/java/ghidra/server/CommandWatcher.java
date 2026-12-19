package ghidra.server;

/** Fixture-only administrative queue polling for hosts without available inotify watches.
 * Never packaged into the extension or runtime. Repository/auth/VCS code remains native.
 */
public final class CommandWatcher implements Runnable {
    private final RepositoryManager manager;
    private volatile boolean stopped;
    CommandWatcher(RepositoryManager manager) {this.manager=manager;}
    synchronized void dispose(){stopped=true;notifyAll();}
    @Override public void run(){
        while(!stopped){
            try {
                manager.processCommandQueue();
                synchronized(this){if(!stopped)wait(250);}
            } catch(InterruptedException interrupted){Thread.currentThread().interrupt();return;}
              catch(java.io.IOException failure){throw new IllegalStateException("Fixture command queue failed",failure);}
        }
    }
}
