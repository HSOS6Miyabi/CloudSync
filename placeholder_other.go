//go:build !windows

package main

import (
 "io/fs"
 "os"
)
func placeholderEntry(root *os.Root,p string,st fs.FileInfo)(Entry,bool,error){return Entry{},false,nil}
func startCloud(c *Client)(func(),error){return nil,fs.ErrInvalid}
func createCloud(c *Client,p string,e Entry)error{return fs.ErrInvalid}
func markCloud(c *Client,p string,e Entry)error{return nil}
func changeCloud(c *Client,p string,old,next Entry)(bool,error){return false,nil}

func regularEntry(root *os.Root,p string,st fs.FileInfo)bool{return st.Mode().IsRegular()}
