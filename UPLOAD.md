# Put the site on k45w4ra.github.io

The `site` folder is the whole website. GitHub builds it for you, so there is nothing to install except `git`.

Your repo `k45w4ra/k45w4ra.github.io` already exists. These commands add the site to it: only the "Hello" `index.html` is replaced, and your `LICENSE`, `README.md` and history stay.

## Upload

Extract the zip, open a terminal in the extracted `k45w4ra-site` folder, and run these one by one (Linux, macOS, WSL, Git Bash or PowerShell):

```
git clone https://github.com/k45w4ra/k45w4ra.github.io.git
cp -r site/* k45w4ra.github.io/
cd k45w4ra.github.io
git add -A
git commit -m "Add blog"
git push
```

Wait about a minute, then open https://k45w4ra.github.io/

## If something goes wrong

- **`git push` asks for a password:** GitHub doesn't accept your account password here. Install the [GitHub CLI](https://cli.github.com/), run `gh auth login`, then `git push` again.
- **`git commit` says "Please tell me who you are":** run these two, then commit again. This address keeps your real email private.

  ```
  git config user.name "k45w4ra"
  git config user.email "191531951+k45w4ra@users.noreply.github.com"
  ```

- **The page doesn't change:** in the repo, open Settings > Pages. The source should be "Deploy from a branch", branch `main`, folder `/ (root)`. The Actions tab shows whether the build failed.

## Add a new article later

1. Put the images in `assets/img/my-article/`.
2. Create `_posts/2027-01-15-my-article.md` (the date and name in the file name matter: this one becomes `k45w4ra.github.io/my-article/`):

   ````
   ---
   title: "My article"
   description: "One sentence for the home page."
   tags: [pwn, ctf]
   cover: /assets/img/my-article/cover.png
   ---
   Text in Markdown.

   ![What the picture shows](/assets/img/my-article/1.png)

   ```python
   print("code")
   ```
   ````

3. Run `git add -A`, `git commit -m "New article"`, `git push`.

A post dated in the future stays hidden until the site is built again after that date. If your text contains `{{` or `{%` (common in template-injection writeups), put `{% raw %}` before it and `{% endraw %}` after it, or the text disappears or breaks the build.
